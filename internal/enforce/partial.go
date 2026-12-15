package enforce

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

// Partial-execution & provider-failure semantics (H3-ENF-14).
//
// A real enforcement adapter often applies an action in several sub-steps
// against an external provider (install a rule, then confirm it; restrict a
// source on two edge nodes; revoke then verify a session). A step can fail
// after an earlier one took effect — the provider half-applied. If the engine
// reads a non-nil error as "nothing happened," it both (a) believes the source
// is uncontained when a partial control is actually in place, and (b) leaks the
// applied sub-step with nothing scheduled to reverse it.
//
// This file makes partial application a first-class, honestly-reported outcome:
//   - An adapter that half-applies returns a *PartialError naming the applied
//     and pending sub-steps and a rollback token for what DID take effect.
//   - Apply turns that into a Receipt whose State is StatePartial and whose
//     Contained() is false, so NOTHING downstream may claim containment.
//   - Reverse rolls back exactly what a Receipt says took effect, so a partial
//     application is always cleanable.
//
// None of this weakens the chokepoint: Apply/Reverse call strategy.Enforce /
// strategy.ReverseAuthorized, which still refuse any AuthorizedAction the kernel
// did not mint.

// ExecState describes how much of an enforcement attempt actually took effect.
type ExecState string

const (
	// StateApplied means every sub-step took effect: the action is in force.
	StateApplied ExecState = "applied"
	// StatePartial means some sub-steps took effect and at least one failed.
	// The action is NOT in force as declared and must not be treated as
	// containment; the applied sub-steps still need reversing.
	StatePartial ExecState = "partial"
	// StateFailed means nothing took effect.
	StateFailed ExecState = "failed"
)

// Receipt is the honest outcome of an Execute attempt. It is what a caller
// inspects instead of assuming a nil error equals success.
type Receipt struct {
	ActionID evidence.ID `json:"action_id"`
	State    ExecState   `json:"state"`
	// RollbackToken reverses whatever took effect; present for StateApplied and
	// StatePartial (a partial still left something to undo), empty for StateFailed.
	RollbackToken string `json:"rollback_token,omitempty"`
	// Applied and Pending name the sub-steps that did and did not take effect.
	Applied []string `json:"applied,omitempty"`
	Pending []string `json:"pending,omitempty"`
	// Err is the underlying failure detail when not fully applied.
	Err string `json:"err,omitempty"`
}

// Contained reports whether this receipt may be treated as containment. ONLY a
// fully-applied receipt counts: a partial or failed one never claims
// containment, so the engine/loop keeps treating the source as uncontained
// (H3-ENF-14 / the "rollback completed != recovered" discipline).
func (r Receipt) Contained() bool { return r.State == StateApplied }

// NeedsReversal reports whether the receipt left an effect that must be undone
// (a full or partial application).
func (r Receipt) NeedsReversal() bool {
	return r.RollbackToken != "" && (r.State == StateApplied || r.State == StatePartial)
}

// PartialError is returned from an adapter's Enforce when it half-applied. It
// names the applied and pending sub-steps and carries a rollback token for the
// part that took effect, so the caller can both refuse to claim containment and
// reverse the applied sub-steps.
type PartialError struct {
	Applied []string
	Pending []string
	Token   string // rollback token for the applied sub-steps
	Cause   error
}

func (e *PartialError) Error() string {
	return fmt.Sprintf("enforce: partial execution (applied %s; pending %s): %v",
		strings.Join(e.Applied, ","), strings.Join(e.Pending, ","), e.Cause)
}

func (e *PartialError) Unwrap() error { return e.Cause }

// Apply runs a kernel-minted AuthorizedAction through the adapter's embedded
// Executor (via the fail-closed strategy.Enforce) and returns a Receipt that
// records partial application honestly. A caller MUST branch on the Receipt's
// State / Contained(), never on "err == nil" alone.
func Apply(exec strategy.Executor, aa strategy.AuthorizedAction) Receipt {
	act := aa.Action()
	token, err := strategy.Enforce(exec, aa)
	r := Receipt{ActionID: act.ID}
	if err == nil {
		r.State = StateApplied
		r.RollbackToken = token
		return r
	}
	var pe *PartialError
	if errors.As(err, &pe) {
		r.State = StatePartial
		r.RollbackToken = pe.Token
		r.Applied = append([]string(nil), pe.Applied...)
		r.Pending = append([]string(nil), pe.Pending...)
		r.Err = err.Error()
		return r
	}
	// A plain error means nothing took effect (the provider rejected before any
	// sub-step applied). If an adapter can half-apply, it MUST signal that with
	// a *PartialError rather than a bare error.
	r.State = StateFailed
	r.Err = err.Error()
	return r
}

// Reverse rolls back exactly what a Receipt says took effect, through the
// fail-closed strategy.ReverseAuthorized. It is a no-op (nil) for a receipt that
// left nothing to undo.
func Reverse(exec strategy.Executor, aa strategy.AuthorizedAction, r Receipt) error {
	if !r.NeedsReversal() {
		return nil
	}
	return strategy.ReverseAuthorized(exec, aa, r.RollbackToken)
}
