package enforce

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Armur-Ai/heramba/internal/alert"
	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/ratelimit"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

// EdgeRateLimiter is Heramba's first PRODUCTION enforcement adapter (H3-ENF-02):
// a real, reversible, expiring, kernel-constrained action that rate-restricts a
// single source at the edge. It installs a bounded per-source entry in a shared
// ratelimit.SourceRestrictor the edge consults on its hot path, and removes it
// on reversal or expiry.
//
// Safety properties it embodies:
//
//   - Kernel-only: it implements strategy.Executor, so its sole effect path
//     (Enforce) is reached only through strategy.Enforce on a kernel-minted
//     AuthorizedAction. In OBSERVE/shadow the kernel mints nothing, so Enforce
//     is never called and the restrictor stays empty (observe-safe).
//   - Bounded: it only ever acts on a single source_key scope; it refuses any
//     other scope or action type. Nothing is global.
//   - Reversible + expiring: Rollback releases the restriction, and each
//     installed entry self-expires at enforcedAt+Duration as a backstop beyond
//     the engine's Tick-driven auto-reversal.
//   - Audited: install and reversal each emit a high-signal event into the
//     evidence pipeline via the alert sink.
type EdgeRateLimiter struct {
	restrictor *ratelimit.SourceRestrictor
	sink       alert.Sink
	rps, burst float64
	now        func() time.Time

	mu    sync.Mutex
	byTok map[string]restrictRecord
	byID  map[evidence.ID]string // action id -> token
}

type restrictRecord struct {
	source string
	id     evidence.ID
	expiry time.Time
}

// NewEdgeRateLimiter builds the adapter over a shared restrictor and an alert
// sink, capping each restricted source to rps requests/second with the given
// burst. A nil sink discards audit events.
func NewEdgeRateLimiter(r *ratelimit.SourceRestrictor, sink alert.Sink, rps, burst float64) *EdgeRateLimiter {
	if sink == nil {
		sink = alert.Discard
	}
	return &EdgeRateLimiter{
		restrictor: r,
		sink:       sink,
		rps:        rps,
		burst:      burst,
		now:        func() time.Time { return time.Now().UTC() },
		byTok:      map[string]restrictRecord{},
		byID:       map[evidence.ID]string{},
	}
}

// WithClock overrides the adapter's clock (tests); it also drives the shared
// restrictor's clock so install/expiry use one time source.
func (e *EdgeRateLimiter) WithClock(c func() time.Time) *EdgeRateLimiter {
	e.mu.Lock()
	e.now = c
	e.mu.Unlock()
	if e.restrictor != nil {
		e.restrictor.WithClock(c)
	}
	return e
}

// Capabilities reports what this adapter can do (honest discovery).
func (e *EdgeRateLimiter) Capabilities() Capabilities {
	return Capabilities{
		Name:           "edge-rate-restrict",
		ActionTypes:    []strategy.ActionType{strategy.ActionRateLimit},
		SupportsDryRun: true,
		Reversible:     true,
		Description:    "installs a bounded, expiring per-source rate cap at the edge",
	}
}

// ValidateConfig fails closed when the adapter cannot act.
func (e *EdgeRateLimiter) ValidateConfig() error {
	if e.restrictor == nil {
		return fmt.Errorf("%w: no source restrictor wired", ErrNotConfigured)
	}
	if e.rps <= 0 {
		return fmt.Errorf("%w: rate limit rps must be > 0", ErrNotConfigured)
	}
	return nil
}

// Permissions declares the least-privilege capability it needs.
func (e *EdgeRateLimiter) Permissions() []Permission {
	return []Permission{{
		Resource: "edge",
		Scope:    "per-source rate bucket",
		Reason:   "install and remove a bounded per-source request-rate cap; never org-wide",
	}}
}

// ValidateAction reports whether the adapter can act on an (inert) action with
// no side effect.
func (e *EdgeRateLimiter) ValidateAction(a strategy.Action) error {
	if a.Type != strategy.ActionRateLimit {
		return ErrUnsupportedAction
	}
	kind, id := a.Scope.Subject()
	if kind != "source_key" || id == "" {
		return ErrUnboundedScope
	}
	if a.Duration <= 0 {
		return fmt.Errorf("enforce: rate restriction needs a positive duration")
	}
	return nil
}

// DryRun predicts the effect with no side effects.
func (e *EdgeRateLimiter) DryRun(_ context.Context, a strategy.Action) (DryRun, error) {
	if err := e.ValidateAction(a); err != nil {
		return DryRun{Available: false}, err
	}
	_, id := a.Scope.Subject()
	return DryRun{
		Available:       true,
		Subject:         "source_key:" + id,
		PredictedImpact: a.Impact,
		Summary:         fmt.Sprintf("would cap %s to %.3g req/s (burst %.3g) for %s", id, e.rps, e.burst, a.Duration),
	}, nil
}

// Enforce is the one external-effect method (the embedded strategy.Executor
// seam). It is reached only via strategy.Enforce on a kernel-minted action.
func (e *EdgeRateLimiter) Enforce(a strategy.Action) (string, error) {
	if err := e.ValidateAction(a); err != nil {
		return "", err
	}
	source := a.Scope.SourceKey
	e.mu.Lock()
	now := e.now()
	expiry := now.Add(a.Duration)
	tok := "erl-" + string(a.ID)
	e.byTok[tok] = restrictRecord{source: source, id: a.ID, expiry: expiry}
	e.byID[a.ID] = tok
	e.mu.Unlock()

	e.restrictor.Restrict(source, e.rps, e.burst, expiry)
	e.sink.Emit(event.New(event.KindRateLimited, event.SeverityMedium, source, "",
		"enforced per-source rate restriction installed").
		WithLabel("adapter", "edge-rate-restrict").
		WithLabel("action_id", string(a.ID)).
		WithLabel("phase", "enforce").
		WithLabel("expires_at", expiry.Format(time.RFC3339)))
	return tok, nil
}

// Rollback reverses an installed restriction.
func (e *EdgeRateLimiter) Rollback(_ strategy.Action, token string) error {
	e.mu.Lock()
	rec, ok := e.byTok[token]
	if ok {
		delete(e.byTok, token)
		delete(e.byID, rec.id)
	}
	e.mu.Unlock()
	if !ok {
		return ErrUnknownToken
	}
	e.restrictor.Release(rec.source)
	e.sink.Emit(event.New(event.KindRateLimited, event.SeverityInfo, rec.source, "",
		"per-source rate restriction reversed").
		WithLabel("adapter", "edge-rate-restrict").
		WithLabel("action_id", string(rec.id)).
		WithLabel("phase", "reverse"))
	return nil
}

// Status reports the adapter's live view of an enforced action.
func (e *EdgeRateLimiter) Status(_ context.Context, id evidence.ID) (Status, error) {
	e.mu.Lock()
	tok, ok := e.byID[id]
	rec := e.byTok[tok]
	e.mu.Unlock()
	if !ok {
		return Status{Known: false}, nil
	}
	active := e.restrictor.Active(rec.source)
	detail := "restriction active"
	if !active {
		detail = "restriction expired or released"
	}
	return Status{Known: true, Active: active, Detail: detail}, nil
}

// Verify positively confirms the control is in place — it checks the concrete
// restrictor entry, never the mere absence of later activity (H3-VER-01).
func (e *EdgeRateLimiter) Verify(_ context.Context, id evidence.ID) (Verification, error) {
	e.mu.Lock()
	tok, ok := e.byID[id]
	rec := e.byTok[tok]
	e.mu.Unlock()
	if !ok {
		return Verification{Verified: false, Detail: "no such enforced action"}, nil
	}
	if e.restrictor.Active(rec.source) {
		return Verification{Verified: true, Detail: "per-source restriction present at the edge"}, nil
	}
	return Verification{Verified: false, Detail: "restriction not present (expired/released)"}, nil
}

// Health reports whether the adapter can presently enforce.
func (e *EdgeRateLimiter) Health(context.Context) Health {
	h := Health{Name: "edge-rate-restrict", Healthy: e.restrictor != nil && e.rps > 0}
	if !h.Healthy {
		h.Detail = "restrictor missing or rps<=0"
	}
	return h
}

// Compile-time proof the production adapter satisfies both contracts.
var (
	_ Adapter           = (*EdgeRateLimiter)(nil)
	_ strategy.Executor = (*EdgeRateLimiter)(nil)
)
