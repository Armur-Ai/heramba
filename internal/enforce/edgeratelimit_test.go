package enforce

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/ratelimit"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

// capSink captures emitted events for audit assertions.
type capSink struct {
	mu sync.Mutex
	ev []event.Event
}

func (c *capSink) Emit(e event.Event) error {
	c.mu.Lock()
	c.ev = append(c.ev, e)
	c.mu.Unlock()
	return nil
}
func (c *capSink) phases() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, e := range c.ev {
		if p := e.Labels["phase"]; p != "" {
			out = append(out, p)
		}
	}
	return out
}

func rateAction(src string, dur time.Duration) strategy.Action {
	return strategy.NewAction(strategy.ActionRateLimit, strategy.Scope{SourceKey: src},
		strategy.ImpactLow, dur, "test").
		WithEvidence(evidence.EvidenceRef{ID: evidence.NewID("se"), Note: "live detection"})
}

func TestEdgeRateLimiterConformsToContract(t *testing.T) {
	a := NewEdgeRateLimiter(ratelimit.NewSourceRestrictor(), nil, 2, 2)
	if v := ContractViolations(context.Background(), a); len(v) != 0 {
		t.Fatalf("edge rate-limiter violates the adapter contract: %v", v)
	}
	if err := a.ValidateConfig(); err != nil {
		t.Fatalf("a configured adapter should validate: %v", err)
	}
}

func TestEdgeRateLimiterEndToEnd(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	clock := func() time.Time { return now }

	restrictor := ratelimit.NewSourceRestrictor()
	sink := &capSink{}
	adapter := NewEdgeRateLimiter(restrictor, sink, 1, 1).WithClock(clock)

	eng := strategy.NewEngine(strategy.DefaultPolicy(), strategy.ModeEnforce, adapter)
	eng.SetClock(clock)

	// 1. ENFORCE: submit a bounded, kernel-authorised rate restriction.
	act := rateAction("1.2.3.4", 15*time.Minute)
	ex := eng.Submit(act)
	if ex.Status != strategy.StatusEnforced {
		t.Fatalf("want StatusEnforced, got %q (decision %+v)", ex.Status, ex.Decision)
	}

	// 2. The edge now sees a live restriction on the source (and only it).
	if !restrictor.Active("1.2.3.4") {
		t.Fatal("restriction should be active at the edge after enforce")
	}
	if allowed, restricted := restrictor.Allow("1.2.3.4"); !restricted {
		_ = allowed
		t.Fatal("the restricted source should be governed by the restrictor")
	}
	if _, restricted := restrictor.Allow("9.9.9.9"); restricted {
		t.Fatal("an unrelated source must not be restricted")
	}

	// 3. VERIFY: the adapter positively confirms the concrete control.
	if v, _ := adapter.Verify(context.Background(), act.ID); !v.Verified {
		t.Fatal("verify should confirm the restriction is present")
	}
	if st, _ := adapter.Status(context.Background(), act.ID); !st.Known || !st.Active {
		t.Fatalf("status should report a known, active restriction, got %+v", st)
	}

	// 4. AUDIT: an enforce-phase event reached the evidence pipeline.
	if ph := sink.phases(); len(ph) != 1 || ph[0] != "enforce" {
		t.Fatalf("expected one enforce-phase audit event, got %v", ph)
	}

	// 5. AUTO-REVERSE on expiry: advance past the duration and Tick.
	now = now.Add(16 * time.Minute)
	expired := eng.Tick()
	if len(expired) != 1 || expired[0].Status != strategy.StatusExpired {
		t.Fatalf("action should auto-expire on Tick, got %+v", expired)
	}
	if restrictor.Active("1.2.3.4") {
		t.Fatal("restriction must be gone after auto-reversal")
	}
	if v, _ := adapter.Verify(context.Background(), act.ID); v.Verified {
		t.Fatal("verify should no longer confirm a reversed restriction")
	}
	// Audit now shows enforce then reverse.
	if ph := sink.phases(); len(ph) != 2 || ph[0] != "enforce" || ph[1] != "reverse" {
		t.Fatalf("expected enforce then reverse audit events, got %v", ph)
	}
}

// OBSERVE/shadow must mint nothing: the kernel never authorises, so the adapter
// is never invoked and the edge restrictor stays empty.
func TestEdgeRateLimiterObserveMintsNothing(t *testing.T) {
	restrictor := ratelimit.NewSourceRestrictor()
	sink := &capSink{}
	adapter := NewEdgeRateLimiter(restrictor, sink, 1, 1)

	eng := strategy.NewEngine(strategy.DefaultPolicy(), strategy.ModeShadow, adapter)
	ex := eng.Submit(rateAction("1.2.3.4", 15*time.Minute))
	if ex.Status != strategy.StatusDryRun {
		t.Fatalf("shadow mode must dry-run, got %q", ex.Status)
	}
	if restrictor.ActiveCount() != 0 {
		t.Fatal("observe/shadow must not install any restriction")
	}
	if len(sink.phases()) != 0 {
		t.Fatal("observe/shadow must emit no enforcement audit events")
	}
}

// The adapter's effect path is reachable only through a kernel-minted action.
func TestEdgeRateLimiterRefusesUnmintedAction(t *testing.T) {
	adapter := NewEdgeRateLimiter(ratelimit.NewSourceRestrictor(), nil, 1, 1)
	if _, err := strategy.Enforce(adapter, strategy.AuthorizedAction{}); err != strategy.ErrNotAuthorized {
		t.Fatalf("an unminted action must be refused with ErrNotAuthorized, got %v", err)
	}
}

func TestEdgeRateLimiterRejectsWrongScopeAndType(t *testing.T) {
	adapter := NewEdgeRateLimiter(ratelimit.NewSourceRestrictor(), nil, 1, 1)
	// Session scope (not source_key) is unsupported for an edge source cap.
	bad := strategy.NewAction(strategy.ActionRateLimit, strategy.Scope{SessionID: "s1"}, strategy.ImpactLow, time.Minute, "t")
	if err := adapter.ValidateAction(bad); err != ErrUnboundedScope {
		t.Fatalf("want ErrUnboundedScope for a session scope, got %v", err)
	}
	wrong := strategy.NewAction(strategy.ActionRestrictSession, strategy.Scope{SourceKey: "1.2.3.4"}, strategy.ImpactLow, time.Minute, "t")
	if err := adapter.ValidateAction(wrong); err != ErrUnsupportedAction {
		t.Fatalf("want ErrUnsupportedAction for a non-ratelimit type, got %v", err)
	}
}
