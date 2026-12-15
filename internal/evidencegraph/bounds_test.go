package evidencegraph

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// H2-GRAPH-03 acceptance: under a sustained synthetic event stream the graph
// reaches a bounded steady state — node count never exceeds the cap.
func TestBoundedGrowthSteadyState(t *testing.T) {
	eg := New()
	const cap = 500
	eg.SetBounds(Bounds{MaxNodes: cap})

	base := time.Now().UTC()
	for i := 0; i < 20000; i++ {
		id := evidence.ID(fmt.Sprintf("obs-%d", i))
		eg.AddEntity(id, KindObservation, "req", base.Add(time.Duration(i)*time.Millisecond))
		if n := eg.NodeCount(); n > cap {
			t.Fatalf("node count %d exceeded cap %d at step %d", n, cap, i)
		}
	}
	if eg.NodeCount() != cap {
		t.Fatalf("steady-state node count=%d, want %d", eg.NodeCount(), cap)
	}
	// Eviction is FIFO: the oldest ids are gone, the newest survive.
	if _, ok := eg.Node("obs-0"); ok {
		t.Fatal("oldest node should have been evicted")
	}
	if _, ok := eg.Node("obs-19999"); !ok {
		t.Fatal("newest node should survive")
	}
}

// H2-GRAPH-03 acceptance: concurrent updates are safe (run under -race).
func TestConcurrentUpdatesSafe(t *testing.T) {
	eg := New()
	eg.SetBounds(Bounds{MaxNodes: 1000})
	base := time.Now().UTC()

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				from := evidence.ID(fmt.Sprintf("w%d-a-%d", w, i))
				to := evidence.ID(fmt.Sprintf("w%d-b-%d", w, i))
				ts := base.Add(time.Duration(i) * time.Microsecond)
				eg.AddEntity(from, KindSession, "s", ts)
				eg.AddEntity(to, KindResource, "r", ts)
				// May fail with ErrUnknownEndpoint if an endpoint was evicted
				// between the AddEntity and here — that is correct, not a race.
				_ = eg.AddEdge(evidence.NewProvenancedRelationship(
					evidence.RelObservedAccess, from, to, 1.0, prov()))
				_ = eg.NodeCount()
				_ = eg.NodesByKind(KindSession)
			}
		}(w)
	}
	wg.Wait()
	if n := eg.NodeCount(); n > 1000 {
		t.Fatalf("node count %d exceeded cap after concurrent load", n)
	}
}

// Sweep drops nodes older than the cutoff (time-based expiry).
func TestSweepExpiry(t *testing.T) {
	eg := New()
	base := time.Now().UTC()
	eg.AddEntity("old1", KindObservation, "o", base.Add(-2*time.Hour))
	eg.AddEntity("old2", KindObservation, "o", base.Add(-90*time.Minute))
	eg.AddEntity("fresh", KindObservation, "o", base)

	removed := eg.Sweep(base.Add(-time.Hour))
	if removed != 2 {
		t.Fatalf("Sweep removed %d, want 2", removed)
	}
	if _, ok := eg.Node("fresh"); !ok {
		t.Fatal("fresh node should survive the sweep")
	}
	if eg.NodeCount() != 1 {
		t.Fatalf("NodeCount=%d after sweep, want 1", eg.NodeCount())
	}
}
