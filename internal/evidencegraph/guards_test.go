package evidencegraph

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// Invariant 5: temporal proximity is not causation. A temporal-association edge
// is always inference and can never be asserted as certain.
func TestTemporalProximityIsNotCausation(t *testing.T) {
	eg := New()
	now := time.Now().UTC()
	eg.AddEntity("s1", KindSession, "s1", now)
	eg.AddEntity("s2", KindSession, "s2", now)

	// A certainty claim on a temporal association is refused.
	if err := eg.AddTemporalAssociation("s1", "s2", time.Minute, 1.0, prov()); err != ErrCausationClaim {
		t.Fatalf("expected ErrCausationClaim for certain temporal edge, got %v", err)
	}
	// A reasonable claim is capped below certainty and is inference.
	if err := eg.AddTemporalAssociation("s1", "s2", time.Minute, 0.99, prov()); err != nil {
		t.Fatalf("AddTemporalAssociation: %v", err)
	}
	e := eg.Out("s1")[0]
	if !e.IsInference() {
		t.Fatal("temporal_association must classify as inference")
	}
	if e.Confidence >= 1.0 {
		t.Fatalf("temporal_association confidence %v must stay below certainty", e.Confidence)
	}
}

// Invariant 5: similarity is not common ownership. Sharing a resource (even
// repeatedly) never produces an ownership relation; only an authoritative
// source does.
func TestSimilarityIsNotCommonOwnership(t *testing.T) {
	eg := New()
	now := time.Now().UTC()
	eg.AddEntity("idA", KindIdentity, "A", now)
	eg.AddEntity("idB", KindIdentity, "B", now)

	// Many shared-resource correlations between A and B.
	for i := 0; i < 5; i++ {
		if err := eg.AddSharedResource("idA", "idB", 0.9, prov()); err != nil {
			t.Fatalf("AddSharedResource: %v", err)
		}
	}
	if eg.HasOwnership("idA", "idB") {
		t.Fatal("shared resources must not imply common ownership")
	}

	// An ownership edge derived from a correlation sensor is rejected.
	corr := evidence.Provenance{Sensor: sensorShared, ObservedAt: now}
	if err := eg.AddOwnership("idA", "idB", corr); err != ErrInferredOwnership {
		t.Fatalf("expected ErrInferredOwnership, got %v", err)
	}

	// Ownership from an authoritative config source is accepted.
	auth := evidence.Provenance{Sensor: "iam-config", ObservedAt: now}
	if err := eg.AddOwnership("idA", "idB", auth); err != nil {
		t.Fatalf("authoritative AddOwnership: %v", err)
	}
	if !eg.HasOwnership("idA", "idB") {
		t.Fatal("authoritative ownership edge should be queryable")
	}
}
