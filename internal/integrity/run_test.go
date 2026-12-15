package integrity

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

func TestMonitorRunPeriodicEvaluation(t *testing.T) {
	src := NewStaticSource("cfg", sampleState(CategoryAppConfig, "k", "v0"))
	store := evidence.NewStore()
	m, _ := newTestMonitor(t, src, NewStaticAuthorizer(), store)
	if err := m.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}

	ticks := make(chan time.Time)
	results := make(chan Evaluation, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		_ = m.Run(ctx, ticks, func(ev Evaluation, _ error) { results <- ev })
	}()

	// Tick 1: no change → clean.
	ticks <- time.Time{}
	if ev := <-results; ev.HasDrift() {
		t.Fatalf("tick 1 should be clean, got %+v", ev.Drift)
	}
	// Mutate out-of-band, then tick 2 → drift.
	src.Set(sampleState(CategoryAppConfig, "k", "v1"))
	ticks <- time.Time{}
	if ev := <-results; !ev.HasDrift() {
		t.Fatal("tick 2 after mutation should drift")
	}
	if e, _, _, _ := store.Counts(); e != 1 {
		t.Fatalf("periodic drift should have emitted one observation, got %d", e)
	}

	cancel()
	// Closing ticks also ends the loop cleanly.
	close(ticks)
}

// TestMonitorRunRaceConcurrentBaselineReads runs periodic evaluation while a
// second goroutine continuously reads the baseline. Run with -race.
func TestMonitorRunRaceConcurrentBaselineReads(t *testing.T) {
	src := NewStaticSource("deploy", sampleState(CategoryDeploymentManifest, "app", "v0"))
	auth := NewStaticAuthorizer(AuthorizedChange{
		ID:         "rolling",
		Categories: []Category{CategoryDeploymentManifest},
	})
	m, _ := newTestMonitor(t, src, auth, evidence.NewStore())
	if err := m.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}

	ticks := make(chan time.Time)
	done := make(chan Evaluation)
	ctx, cancel := context.WithCancel(context.Background())

	go func() {
		_ = m.Run(ctx, ticks, func(ev Evaluation, _ error) { done <- ev })
	}()

	// Reader: hammer Baseline() (RLock) concurrently with Check's adopt (Lock).
	var wg sync.WaitGroup
	wg.Add(1)
	stop := make(chan struct{})
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = m.Baseline().Version
			}
		}
	}()

	// Each tick mutates an authorised category, so Check adopts a new baseline
	// (the write path) while the reader reads it.
	for i := 0; i < 20; i++ {
		src.Set(sampleState(CategoryDeploymentManifest, "app", time.Duration(i).String()))
		ticks <- time.Time{}
		<-done
	}

	close(stop)
	wg.Wait()
	cancel()

	if m.Baseline().Version < 2 {
		t.Fatalf("expected baseline to have advanced via adoptions, got v%d", m.Baseline().Version)
	}
}
