package strategy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// Executor performs the bounded, real effect of an enforced action and returns
// a rollback token. It is the ONLY place an action has an external effect, and
// it is called only after policy allows, approval is granted (if required), the
// engine is in enforce mode, and the emergency kill-switch is off. In shadow
// mode the executor is never called.
type Executor interface {
	Enforce(a Action) (rollbackToken string, err error)
	Rollback(a Action, token string) error
}

// Clock lets tests control time for expiry.
type Clock func() time.Time

// Engine validates and (optionally) enforces actions under policy. It owns the
// audit log, approvals, expiry, rollback, and the emergency disable.
type Engine struct {
	mu        sync.Mutex
	policy    Policy
	mode      Mode
	exec      Executor
	kernel    *Kernel // the guardrail chokepoint every enforcement crosses
	now       Clock
	disabled  bool // emergency kill-switch: when true, nothing is enforced
	active    map[evidence.ID]*ActionExecution
	audit     []ActionExecution
	auditSink func(ActionExecution)
}

// NewEngine builds an engine. A nil executor is allowed (pure shadow/testing).
// The engine owns a guardrail Kernel built from the same policy and mode: every
// action it enforces is minted by that kernel, so there is no engine path to a
// real effect that bypasses the deterministic guardrail (H1-ACT-06).
func NewEngine(policy Policy, mode Mode, exec Executor) *Engine {
	return &Engine{
		policy: policy,
		mode:   mode,
		exec:   exec,
		kernel: NewKernel(policy, mode, nil),
		now:    func() time.Time { return time.Now().UTC() },
		active: map[evidence.ID]*ActionExecution{},
	}
}

// SetClock overrides the clock (tests). The kernel shares the engine's clock so
// an authorised action's timestamp matches its enforcement.
func (e *Engine) SetClock(c Clock) { e.now = c; e.kernel.SetClock(c) }

// SetBudget installs a blast-radius budget the engine's kernel applies to every
// enforced action. A nil budget (the default) means no aggregate cap.
func (e *Engine) SetBudget(b *BlastBudget) { e.kernel.budget = b }

// effectivePosture is the posture the kernel runs under for this engine right
// now: enforce only when the mode is enforce, the kill-switch is off, and an
// executor is wired. Otherwise observe/shadow (validated, never enforced).
func (e *Engine) effectivePosture() Mode {
	if e.mode == ModeEnforce && !e.disabled && e.exec != nil {
		return ModeEnforce
	}
	return ModeShadow
}

// SetAuditSink registers a callback invoked for every audit record.
func (e *Engine) SetAuditSink(f func(ActionExecution)) { e.auditSink = f }

// EmergencyDisable flips the kill-switch: all enforcement stops and every active
// action is rolled back. Fail-safe for operators.
func (e *Engine) EmergencyDisable() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.disabled = true
	for _, ex := range e.active {
		e.rollbackLocked(ex, "emergency disable")
	}
}

// Enabled reports whether enforcement is currently possible.
func (e *Engine) Enabled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return !e.disabled
}

// Submit runs an action through the full lifecycle: policy → (shadow? dry-run) →
// (approval?) → enforce → schedule expiry. It returns the resulting execution
// record. Submit never enforces in shadow mode and never enforces when
// disabled. An LLM-proposed action takes exactly this path — no shortcut.
func (e *Engine) Submit(a Action) ActionExecution {
	e.mu.Lock()
	defer e.mu.Unlock()

	res := e.kernel.decide(Recommend(a), e.effectivePosture(), false, "")
	ex := ActionExecution{Action: a, Decision: res.PolicyDecision, Status: StatusProposed}

	switch res.Decision.Verdict {
	case VerdictDeny:
		ex.Status = StatusRejected
		if res.Decision.Has(ReasonBudgetExceeded) {
			ex.Notes = append(ex.Notes, "denied by blast-radius budget")
		}
		return e.record(ex)
	case VerdictNeedApproval:
		ex.Status = StatusPending
		ex.Notes = append(ex.Notes, "awaiting operator approval")
		e.active[a.ID] = &ex
		return e.record(ex)
	case VerdictDryRunOnly:
		ex.Status = StatusDryRun
		why := "shadow mode: validated, not enforced"
		if e.disabled {
			why = "enforcement disabled: validated, not enforced"
		} else if e.exec == nil {
			why = "no executor wired: validated, not enforced"
		}
		ex.Notes = append(ex.Notes, why)
		return e.record(ex)
	}
	// Allowed and minted by the kernel: enforce the authorised action.
	return e.enforceLocked(&ex, *res.Authorized)
}

// Approve enforces a previously-pending action (operator action). It re-checks
// the engine state; a disabled or shadow engine still will not enforce.
func (e *Engine) Approve(id evidence.ID, approver string) (ActionExecution, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ex, ok := e.active[id]
	if !ok || ex.Status != StatusPending {
		return ActionExecution{}, errors.New("strategy: no pending action with that id")
	}
	ex.Notes = append(ex.Notes, "approved by "+approver)
	// Re-run the chokepoint with the approval satisfied. A hard deny or an
	// exhausted budget still refuses; shadow/disabled still will not enforce.
	res := e.kernel.decide(Recommend(ex.Action), e.effectivePosture(), true, approver)
	switch res.Decision.Verdict {
	case VerdictAllow:
		return e.enforceLocked(ex, *res.Authorized), nil
	case VerdictDeny:
		ex.Status = StatusRejected
		ex.Notes = append(ex.Notes, "approved but denied by guardrail kernel")
		return e.record(*ex), nil
	default: // dry-run-only
		ex.Status = StatusDryRun
		ex.Notes = append(ex.Notes, "approved but not enforced (shadow/disabled)")
		return e.record(*ex), nil
	}
}

// enforceLocked performs the actual enforcement of a kernel-minted authorised
// action via the guarded Enforce entrypoint and schedules expiry. Caller holds
// the lock.
func (e *Engine) enforceLocked(ex *ActionExecution, aa AuthorizedAction) ActionExecution {
	token, err := Enforce(e.exec, aa)
	if err != nil {
		ex.Status = StatusRejected
		ex.Notes = append(ex.Notes, "executor error (fail-safe, no enforcement): "+err.Error())
		return e.record(*ex)
	}
	now := e.now()
	ex.Status = StatusEnforced
	ex.EnforcedAt = now
	ex.ExpiresAt = now.Add(ex.Action.Duration)
	ex.RollbackToken = token
	e.active[ex.Action.ID] = ex
	return e.record(*ex)
}

// Tick expires actions whose duration has elapsed, rolling them back. Operators
// (or a background loop) call it periodically. It returns expired executions.
func (e *Engine) Tick() []ActionExecution {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	var expired []ActionExecution
	for id, ex := range e.active {
		if ex.Status == StatusEnforced && !ex.ExpiresAt.IsZero() && now.After(ex.ExpiresAt) {
			e.rollbackLocked(ex, "duration expired")
			ex.Status = StatusExpired
			expired = append(expired, *ex)
			delete(e.active, id)
		}
	}
	return expired
}

// Rollback manually reverses an enforced action.
func (e *Engine) Rollback(id evidence.ID, reason string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ex, ok := e.active[id]
	if !ok {
		return errors.New("strategy: no active action with that id")
	}
	e.rollbackLocked(ex, reason)
	delete(e.active, id)
	return nil
}

func (e *Engine) rollbackLocked(ex *ActionExecution, reason string) {
	if ex.Status != StatusEnforced {
		return
	}
	if e.exec != nil && ex.RollbackToken != "" {
		if err := e.exec.Rollback(ex.Action, ex.RollbackToken); err != nil {
			ex.Notes = append(ex.Notes, "rollback error: "+err.Error())
		}
	}
	ex.Status = StatusRolledBack
	ex.RolledBackAt = e.now()
	ex.Notes = append(ex.Notes, "rolled back: "+reason)
	e.record(*ex)
}

// record appends to the audit log and fans out to the sink. Caller holds lock.
func (e *Engine) record(ex ActionExecution) ActionExecution {
	e.audit = append(e.audit, ex)
	if e.auditSink != nil {
		e.auditSink(ex)
	}
	return ex
}

// Audit returns a copy of the audit log.
func (e *Engine) Audit() []ActionExecution {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]ActionExecution(nil), e.audit...)
}

// newRollbackToken is used by executors that want a random token.
func newRollbackToken() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// recordingExecutor is a test/simple executor that just tracks enforced scopes.
type recordingExecutor struct {
	mu       sync.Mutex
	enforced map[string]Action
}

// NewRecordingExecutor returns an Executor that records enforcement in memory —
// useful for shadow-to-enforce testing and for a honeypot-only deployment where
// the "effect" is purely internal state.
func NewRecordingExecutor() *recordingExecutor {
	return &recordingExecutor{enforced: map[string]Action{}}
}

func (r *recordingExecutor) Enforce(a Action) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	tok := newRollbackToken()
	r.enforced[tok] = a
	return tok, nil
}

func (r *recordingExecutor) Rollback(a Action, token string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.enforced[token]; !ok {
		return fmt.Errorf("unknown rollback token %q", token)
	}
	delete(r.enforced, token)
	return nil
}

// ActiveCount reports how many actions the recording executor currently holds.
func (r *recordingExecutor) ActiveCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.enforced)
}
