package evidencegraph

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// H2-GRAPH-05 acceptance: retracting a root observation demotes every dependent
// hypothesis. Hypotheses whose entire basis is retracted are withdrawn
// (rejected); hypotheses with surviving roots are revised (confidence pulled
// down but kept open).
func TestRetractDemotesDependents(t *testing.T) {
	eg := New()
	now := time.Now().UTC()

	eg.AddEntity("root", KindObservation, "login burst", now)
	eg.AddEntity("other", KindObservation, "decoy hit", now)

	// h1 rests only on root → should be withdrawn.
	h1 := evidence.NewHypothesis("sessions share an actor", 0.8, time.Hour)
	// h2 rests on root AND other → should be revised, not withdrawn.
	h2 := evidence.NewHypothesis("coordinated campaign", 0.7, time.Hour)
	eg.AddHypothesis(h1)
	eg.AddHypothesis(h2)

	mustDep(t, eg, h1.ID, "root")
	mustDep(t, eg, h2.ID, "root")
	mustDep(t, eg, h2.ID, "other")

	c1Before, c2Before := h1.Confidence, h2.Confidence

	demoted, err := eg.Retract("root", "raw log line proved to be a replay artifact")
	if err != nil {
		t.Fatalf("Retract: %v", err)
	}
	if len(demoted) != 2 {
		t.Fatalf("demoted %v, want both hypotheses", demoted)
	}

	// Both demoted (confidence dropped) and a contradiction edge recorded.
	if h1.Confidence >= c1Before || h2.Confidence >= c2Before {
		t.Fatalf("confidences not reduced: h1 %v->%v, h2 %v->%v", c1Before, h1.Confidence, c2Before, h2.Confidence)
	}
	// h1 withdrawn (all roots gone), h2 revised (still open, 'other' survives).
	if h1.Status != evidence.StatusRejected {
		t.Fatalf("h1 should be withdrawn/rejected, got %q", h1.Status)
	}
	if h2.Status != evidence.StatusOpen {
		t.Fatalf("h2 should stay open (revised), got %q", h2.Status)
	}
	if !eg.Retracted("root") {
		t.Fatal("observation should be marked retracted")
	}
	// A contradiction edge root -> h1 must exist.
	var found bool
	for _, e := range eg.Out("root") {
		if e.Kind == evidence.RelContradicts && e.To == h1.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("expected a contradiction edge from the retracted observation to h1")
	}
}

func TestRetractUnknownObservation(t *testing.T) {
	eg := New()
	if _, err := eg.Retract("nope", "x"); err != ErrUnknownEndpoint {
		t.Fatalf("expected ErrUnknownEndpoint, got %v", err)
	}
}
