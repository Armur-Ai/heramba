package evidencegraph

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// H2-GRAPH-04 acceptance: the evidence-dependency DAG correctly identifies two
// hypotheses that share a root observation, so fusion will not double-count
// them as independent confirmations.
func TestSharedRootObservation(t *testing.T) {
	eg := New()
	now := time.Now().UTC()
	eg.AddEntity("obsA", KindObservation, "obsA", now)
	eg.AddEntity("obsB", KindObservation, "obsB", now)
	eg.AddEntity("hyp1", KindHypothesis, "same-actor", now)
	eg.AddEntity("hyp2", KindHypothesis, "coordinated", now)

	// hyp1 rests on obsA and obsB; hyp2 rests on obsA only.
	mustDep(t, eg, "hyp1", "obsA")
	mustDep(t, eg, "hyp1", "obsB")
	mustDep(t, eg, "hyp2", "obsA")

	if got := eg.RootObservations("hyp1"); len(got) != 2 {
		t.Fatalf("hyp1 roots = %v, want 2", got)
	}
	shared := eg.SharedRoots("hyp1", "hyp2")
	if len(shared) != 1 || shared[0] != "obsA" {
		t.Fatalf("SharedRoots = %v, want [obsA]", shared)
	}
}

// Transitive dependency: a conclusion that rests on another conclusion still
// resolves to the underlying root observation.
func TestTransitiveRoots(t *testing.T) {
	eg := New()
	now := time.Now().UTC()
	eg.AddEntity("obs", KindObservation, "obs", now)
	eg.AddEntity("finding", KindFinding, "f", now)
	eg.AddEntity("hyp", KindHypothesis, "h", now)
	mustDep(t, eg, "finding", "obs")
	mustDep(t, eg, "hyp", "finding")

	roots := eg.RootObservations("hyp")
	if len(roots) != 1 || roots[0] != "obs" {
		t.Fatalf("transitive roots = %v, want [obs]", roots)
	}
}

// The dependency structure must stay acyclic.
func TestDependencyCycleRejected(t *testing.T) {
	eg := New()
	now := time.Now().UTC()
	eg.AddEntity("h1", KindHypothesis, "h1", now)
	eg.AddEntity("h2", KindHypothesis, "h2", now)
	mustDep(t, eg, "h1", "h2")
	// h2 -> h1 would close a loop.
	if err := eg.AddDependency("h2", "h1", 0.8, prov()); err != ErrDependencyCycle {
		t.Fatalf("expected ErrDependencyCycle, got %v", err)
	}
	// A dependency with no provenance is rejected.
	if err := eg.AddDependency("h1", "h2", 0.8, evidence.Provenance{}); err != ErrNoProvenance {
		t.Fatalf("expected ErrNoProvenance, got %v", err)
	}
}

func mustDep(t *testing.T, eg *Graph, conclusion, dependsOn evidence.ID) {
	t.Helper()
	if err := eg.AddDependency(conclusion, dependsOn, 0.9, prov()); err != nil {
		t.Fatalf("AddDependency %s->%s: %v", conclusion, dependsOn, err)
	}
}
