package strategy

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

func TestInlineAccountantConsumesSharedBudget(t *testing.T) {
	now := time.Unix(0, 0)
	budget := NewBlastBudget(time.Minute, 3).WithClock(func() time.Time { return now }) // cap weight 3/subject
	acc := NewInlineAccountant(budget)

	// Three low-impact (weight 1) inline effects on one source fit the cap.
	for i := 0; i < 3; i++ {
		if !acc.AccountInline("source_key", "1.2.3.4", "low") {
			t.Fatalf("inline effect %d should fit within the budget", i)
		}
	}
	if used := acc.Used("source_key", "1.2.3.4"); used != 3 {
		t.Fatalf("budget should have accounted for 3 inline effects, got %d", used)
	}
	// The 4th breaches the per-subject blast-radius cap.
	if acc.AccountInline("source_key", "1.2.3.4", "low") {
		t.Fatal("the 4th inline effect must breach the aggregate budget")
	}
	// A different source is independent.
	if !acc.AccountInline("source_key", "5.6.7.8", "low") {
		t.Fatal("a different source has its own budget")
	}
}

func TestInlineAndMintedShareOneBudget(t *testing.T) {
	now := time.Unix(0, 0)
	budget := NewBlastBudget(time.Minute, 5).WithClock(func() time.Time { return now })
	acc := NewInlineAccountant(budget)

	// A minted medium action (weight 4) consumes the shared budget via the kernel.
	k := NewKernel(DefaultPolicy(), ModeEnforce, budget)
	k.SetClock(func() time.Time { return now })
	// Medium impact needs approval under DefaultPolicy; authorise it.
	act := NewAction(ActionRestrictSession, Scope{SessionID: "s1"}, ImpactMedium, time.Minute, "test").
		WithEvidence(evidence.EvidenceRef{ID: evidence.NewID("se"), Note: "t"})
	res := k.AuthorizeApproved(Recommend(act), "operator")
	if res.Authorized == nil {
		t.Fatalf("expected a mint, got verdict %q", res.Decision.Verdict)
	}
	// The SAME subject now has weight 4 charged; an inline weight-1 fits (total 5)...
	if !acc.AccountInline("session_id", "s1", "low") {
		t.Fatal("an inline low effect should fit alongside the minted medium (4+1=5)")
	}
	// ...but a further inline effect breaches the shared cap of 5.
	if acc.AccountInline("session_id", "s1", "low") {
		t.Fatal("inline and minted effects must draw down one shared budget")
	}
}

func TestNilInlineAccountantIsUnlimited(t *testing.T) {
	var a *InlineBudgetAccountant
	if !a.AccountInline("source_key", "x", "high") {
		t.Fatal("a nil accountant must be unlimited")
	}
	if NewInlineAccountant(nil).AccountInline("source_key", "x", "high") == false {
		t.Fatal("a nil budget must be unlimited")
	}
}

func TestInlineUnboundedScopeFailsClosed(t *testing.T) {
	budget := NewBlastBudget(time.Minute, 10)
	acc := NewInlineAccountant(budget)
	if acc.AccountInline("mystery", "x", "low") {
		t.Fatal("an unknown subject kind must fail closed (no unbounded accounting)")
	}
}
