package strategy

import (
	"testing"
	"time"
)

// The engine's enforcement path now goes through the guardrail kernel, so a
// blast-radius budget installed on the engine caps aggregate enforcement: once
// the budget is exhausted the engine rejects further actions and the executor
// is never touched for them (H1-ACT-06 + H1-ACT-05 wired into the engine).
func TestEngineHonoursBlastRadiusBudget(t *testing.T) {
	exec := NewRecordingExecutor()
	e := NewEngine(DefaultPolicy(), ModeEnforce, exec)
	fixed := time.Date(2026, 5, 5, 0, 0, 0, 0, time.UTC)
	e.SetClock(func() time.Time { return fixed })
	e.SetBudget(NewBlastBudget(time.Hour, 3).WithClock(func() time.Time { return fixed })) // cap 3 low-impact

	src := "7.7.7.7"
	for i := 0; i < 3; i++ {
		ex := e.Submit(NewAction(ActionRateLimit, Scope{SourceKey: src}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...))
		if ex.Status != StatusEnforced {
			t.Fatalf("action %d status = %v, want enforced", i, ex.Status)
		}
	}
	if exec.ActiveCount() != 3 {
		t.Fatalf("executor active = %d, want 3", exec.ActiveCount())
	}
	// The fourth breaches the budget: rejected, executor untouched.
	ex := e.Submit(NewAction(ActionRateLimit, Scope{SourceKey: src}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...))
	if ex.Status != StatusRejected {
		t.Fatalf("budget breacher status = %v, want rejected", ex.Status)
	}
	if exec.ActiveCount() != 3 {
		t.Fatalf("budget-denied action reached the executor: active = %d", exec.ActiveCount())
	}
}

// Even in enforce mode, the engine only ever enforces actions the kernel minted.
// A denied action (no mint) never produces an executor effect.
func TestEngineNeverEnforcesWithoutMint(t *testing.T) {
	exec := NewRecordingExecutor()
	e := NewEngine(DefaultPolicy(), ModeEnforce, exec)
	// Disallowed type → hard deny, no mint.
	ex := e.Submit(NewAction("delete_everything", Scope{SourceKey: "x"}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...))
	if ex.Status != StatusRejected {
		t.Fatalf("status = %v, want rejected", ex.Status)
	}
	if exec.ActiveCount() != 0 {
		t.Fatal("unauthorised action reached the executor")
	}
}
