package strategy

import (
	"testing"
	"time"
)

func TestBudgetNilIsUnlimited(t *testing.T) {
	var b *BlastBudget
	for i := 0; i < 100; i++ {
		if ok, _ := b.Reserve(Scope{SourceKey: "x"}, ImpactHigh); !ok {
			t.Fatal("nil budget denied a reservation")
		}
	}
	if b.Used(Scope{SourceKey: "x"}) != 0 {
		t.Fatal("nil budget reported non-zero usage")
	}
}

func TestBudgetPerSubjectCap(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := NewBlastBudget(time.Hour, 3).WithClock(func() time.Time { return base })

	// Three low-impact (weight 1) actions fit a cap of 3.
	for i := 0; i < 3; i++ {
		if ok, _ := b.Reserve(Scope{SourceKey: "s"}, ImpactLow); !ok {
			t.Fatalf("reservation %d within cap was denied", i)
		}
	}
	if used := b.Used(Scope{SourceKey: "s"}); used != 3 {
		t.Fatalf("used = %d, want 3", used)
	}
	// The fourth breaches the cap and records nothing.
	if ok, usedBefore := b.Reserve(Scope{SourceKey: "s"}, ImpactLow); ok || usedBefore != 3 {
		t.Fatalf("over-cap reservation should be denied at used=3, got ok=%v used=%d", ok, usedBefore)
	}
	if used := b.Used(Scope{SourceKey: "s"}); used != 3 {
		t.Fatalf("denied reservation changed usage: %d", used)
	}
	// A different subject has its own independent bucket.
	if ok, _ := b.Reserve(Scope{SourceKey: "other"}, ImpactLow); !ok {
		t.Fatal("independent subject was charged another subject's budget")
	}
}

func TestBudgetWindowExpiry(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cur := base
	b := NewBlastBudget(10*time.Minute, 2).WithClock(func() time.Time { return cur })

	if ok, _ := b.Reserve(Scope{SourceKey: "s"}, ImpactLow); !ok {
		t.Fatal("first reservation denied")
	}
	if ok, _ := b.Reserve(Scope{SourceKey: "s"}, ImpactLow); !ok {
		t.Fatal("second reservation denied")
	}
	// Full now: third denied.
	if ok, _ := b.Reserve(Scope{SourceKey: "s"}, ImpactLow); ok {
		t.Fatal("third reservation should breach a cap of 2")
	}
	// Advance past the window: old spends expire, budget frees up.
	cur = base.Add(11 * time.Minute)
	if used := b.Used(Scope{SourceKey: "s"}); used != 0 {
		t.Fatalf("window did not expire spends: used=%d", used)
	}
	if ok, _ := b.Reserve(Scope{SourceKey: "s"}, ImpactLow); !ok {
		t.Fatal("reservation denied after window expiry")
	}
}

func TestBudgetGlobalCap(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := NewBlastBudget(time.Hour, 0).WithGlobalCap(2).WithClock(func() time.Time { return base })

	// Per-subject unlimited (0), but the global cap stops aggregate across subjects.
	if ok, _ := b.Reserve(Scope{SourceKey: "a"}, ImpactLow); !ok {
		t.Fatal("first global reservation denied")
	}
	if ok, _ := b.Reserve(Scope{SourceKey: "b"}, ImpactLow); !ok {
		t.Fatal("second global reservation denied")
	}
	if ok, _ := b.Reserve(Scope{SourceKey: "c"}, ImpactLow); ok {
		t.Fatal("third reservation should breach the global cap of 2")
	}
}

// Impact-none actions have no blast radius and never consume budget.
func TestBudgetImpactNoneFree(t *testing.T) {
	b := NewBlastBudget(time.Hour, 1)
	for i := 0; i < 50; i++ {
		if ok, _ := b.Reserve(Scope{SourceKey: "s"}, ImpactNone); !ok {
			t.Fatal("impact-none reservation denied")
		}
	}
	if b.Used(Scope{SourceKey: "s"}) != 0 {
		t.Fatal("impact-none consumed budget")
	}
}
