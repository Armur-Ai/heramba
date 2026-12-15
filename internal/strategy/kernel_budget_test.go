package strategy

import (
	"testing"
	"time"
)

// H1-ACT-05 acceptance: a sequence of individually-permissible actions cannot
// collectively exceed the blast-radius budget. N low-impact rate limits on one
// source pass; the N+1 that breaches the per-subject cap is denied with the
// blast_radius_exceeded code and mints nothing — even though each action is
// individually within policy.
func TestKernelBlastRadiusBudgetDeniesTheBreacher(t *testing.T) {
	const cap = 5 // weight budget; low impact = weight 1
	budget := NewBlastBudget(time.Hour, cap).WithClock(func() time.Time {
		return time.Date(2026, 3, 3, 0, 0, 0, 0, time.UTC)
	})
	k := NewKernel(DefaultPolicy(), ModeEnforce, budget)
	k.SetClock(func() time.Time { return time.Date(2026, 3, 3, 0, 0, 0, 0, time.UTC) })

	src := "9.9.9.9"
	for i := 0; i < cap; i++ {
		res := k.Authorize(lowRL(src))
		if res.Decision.Verdict != VerdictAllow || res.Authorized == nil {
			t.Fatalf("permissible action %d denied: %v", i, res.Decision.Codes())
		}
	}
	// The next one breaches the budget.
	res := k.Authorize(lowRL(src))
	if res.Decision.Verdict != VerdictDeny {
		t.Fatalf("budget breacher verdict = %q, want deny", res.Decision.Verdict)
	}
	if !res.Decision.Has(ReasonBudgetExceeded) {
		t.Fatalf("missing blast_radius_exceeded reason: %v", res.Decision.Codes())
	}
	if res.Authorized != nil {
		t.Fatal("budget-denied action minted an authorisation")
	}
	// A different source is unaffected — the cap is per subject, not global here.
	if other := k.Authorize(lowRL("8.8.8.8")); other.Decision.Verdict != VerdictAllow {
		t.Fatalf("independent source denied: %v", other.Decision.Codes())
	}
}

// Dry-run-only (shadow posture) must NOT consume budget: nothing is enforced, so
// nothing counts toward aggregate blast radius.
func TestKernelDryRunDoesNotConsumeBudget(t *testing.T) {
	budget := NewBlastBudget(time.Hour, 1)
	k := NewKernel(DefaultPolicy(), ModeShadow, budget)
	for i := 0; i < 10; i++ {
		res := k.Authorize(lowRL("1.1.1.1"))
		if res.Decision.Verdict != VerdictDryRunOnly {
			t.Fatalf("iteration %d verdict = %q, want dry_run_only", i, res.Decision.Verdict)
		}
	}
	if used := budget.Used(Scope{SourceKey: "1.1.1.1"}); used != 0 {
		t.Fatalf("dry-run consumed %d budget", used)
	}
}

// A high-impact approved action (weight 16) exhausts a smaller budget on its own.
func TestKernelBudgetWeightedByImpact(t *testing.T) {
	budget := NewBlastBudget(time.Hour, ImpactWeight(ImpactMedium)) // room for one medium, not a high
	p := DefaultPolicy()
	p.ApprovalRequiredAtOrAbove = ImpactHigh // allow medium without approval for this test
	k := NewKernel(p, ModeEnforce, budget)

	med := Recommend(NewAction(ActionRestrictSession, Scope{SessionID: "s1"}, ImpactMedium, time.Minute, "planner").WithEvidence(ev()...))
	if res := k.Authorize(med); res.Decision.Verdict != VerdictAllow {
		t.Fatalf("first medium action denied: %v", res.Decision.Codes())
	}
	// Second medium on the same subject breaches (medium weight already spent).
	if res := k.Authorize(med); res.Decision.Verdict != VerdictDeny || !res.Decision.Has(ReasonBudgetExceeded) {
		t.Fatalf("second medium should breach budget, got %v %v", res.Decision.Verdict, res.Decision.Codes())
	}
}
