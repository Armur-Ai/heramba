package strategy

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Under concurrent proposals the budget must grant EXACTLY the cap, never more:
// atomic check-and-record means two goroutines can't both spend the last unit.
// Run with -race to also prove there is no data race on the shared budget.
func TestBudgetConcurrentReserveExact(t *testing.T) {
	const cap = 25
	const goroutines = 200
	// Large window + fixed clock: nothing expires mid-test.
	b := NewBlastBudget(time.Hour, cap).WithClock(func() time.Time {
		return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	})

	var granted int64
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			if ok, _ := b.Reserve(Scope{SourceKey: "same"}, ImpactLow); ok {
				atomic.AddInt64(&granted, 1)
			}
		}()
	}
	wg.Wait()

	if int(granted) != cap {
		t.Fatalf("granted %d reservations, want exactly cap=%d", granted, cap)
	}
	if used := b.Used(Scope{SourceKey: "same"}); used != cap {
		t.Fatalf("used = %d, want %d", used, cap)
	}
}

// Concurrent reservations across distinct subjects all succeed independently and
// without racing on the shared maps.
func TestBudgetConcurrentDistinctSubjects(t *testing.T) {
	b := NewBlastBudget(time.Hour, 1).WithClock(func() time.Time {
		return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	})
	const n = 300
	var granted int64
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		id := i
		go func() {
			defer wg.Done()
			sc := Scope{SourceKey: string(rune('A'+id%26)) + "-" + time.Duration(id).String()}
			if ok, _ := b.Reserve(sc, ImpactLow); ok {
				atomic.AddInt64(&granted, 1)
			}
		}()
	}
	wg.Wait()
	if int(granted) != n {
		t.Fatalf("granted %d of %d distinct-subject reservations", granted, n)
	}
}
