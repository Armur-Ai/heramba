package strategy

import (
	"testing"
	"time"
)

// Measured performance for the guardrail kernel's hot path (Definition-of-Done:
// measured performance). These benchmarks bound the cost of the chokepoint so a
// later phase can detect regressions; they make no absolute performance claim.

func BenchmarkKernelAuthorizeAllow(b *testing.B) {
	k := NewKernel(DefaultPolicy(), ModeEnforce, nil)
	rec := Recommend(NewAction(ActionRateLimit, Scope{SourceKey: "x"}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = k.Authorize(rec)
	}
}

func BenchmarkKernelAuthorizeDeny(b *testing.B) {
	k := NewKernel(DefaultPolicy(), ModeEnforce, nil)
	rec := Recommend(NewAction(ActionRateLimit, Scope{}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = k.Authorize(rec)
	}
}

// BenchmarkKernelAuthorizeWithBudget exercises the chokepoint with a budget
// reservation on every call under a short window, so the budget stays at a
// realistic steady-state occupancy rather than growing without bound.
func BenchmarkKernelAuthorizeWithBudget(b *testing.B) {
	k := NewKernel(DefaultPolicy(), ModeEnforce, NewBlastBudget(time.Second, 1<<30))
	rec := Recommend(NewAction(ActionRateLimit, Scope{SourceKey: "x"}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = k.Authorize(rec)
	}
}

func BenchmarkBlastBudgetReserve(b *testing.B) {
	budget := NewBlastBudget(time.Second, 1<<30)
	sc := Scope{SourceKey: "x"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = budget.Reserve(sc, ImpactLow)
	}
}
