package evidence

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
)

// Compile-time proof of the closed marker sets.
var (
	_ ObservedClaim = SecurityEvent{}
	_ ObservedClaim = Fact{}
	_ InferredClaim = (*Hypothesis)(nil)
)

// TestProducerSeparatesObservationFromInference is the H1-EVT-03 acceptance
// test. The compile-time guarantee (Producer.Observe cannot take a *Hypothesis)
// is asserted structurally here: a *Hypothesis is NOT an ObservedClaim, so the
// Observe path can never accept it, while Fact/SecurityEvent are.
func TestProducerSeparatesObservationFromInference(t *testing.T) {
	if IsObserved(NewHypothesis("same actor", 0.6, time.Hour)) {
		t.Fatal("a Hypothesis must not satisfy ObservedClaim — inference could pose as fact")
	}
	if !IsObserved(Fact{}) {
		t.Fatal("a Fact must satisfy ObservedClaim")
	}
	if !IsObserved(SecurityEvent{}) {
		t.Fatal("a SecurityEvent must satisfy ObservedClaim")
	}
	if !IsInferred(NewHypothesis("x", 0.5, time.Hour)) {
		t.Fatal("a Hypothesis must satisfy InferredClaim")
	}
	if IsInferred(Fact{}) {
		t.Fatal("a Fact must not satisfy InferredClaim")
	}
}

// TestProducerRoutesToCorrectStore: Observe stores facts/events, Infer stores
// hypotheses, through the correct typed paths.
func TestProducerRoutes(t *testing.T) {
	store := NewStore()
	p := NewProducer(store, "edge")

	// An event with no provenance sensor gets stamped with the producer's name.
	e := NewSecurityEvent(event.KindDecoyHit, event.SeverityHigh, "k",
		Provenance{ObservedAt: time.Now().UTC()})
	e.Confidence = 1
	if err := p.Observe(e); err != nil {
		t.Fatalf("observe event: %v", err)
	}
	fact := NewFact("source k hit decoy /.env", e.ID)
	if err := p.Observe(fact); err != nil {
		t.Fatalf("observe fact: %v", err)
	}
	hyp := NewHypothesis("k and j are one actor", 0.6, time.Hour)
	if err := p.Infer(hyp); err != nil {
		t.Fatalf("infer hypothesis: %v", err)
	}

	events, facts, hyps, _ := store.Counts()
	if events != 1 || facts != 1 || hyps != 1 {
		t.Fatalf("expected 1/1/1, got events=%d facts=%d hyps=%d", events, facts, hyps)
	}
	// The stamped sensor is auditable.
	got, _ := store.Event(e.ID)
	if got.Provenance.Sensor != "edge" {
		t.Fatalf("producer did not stamp sensor, got %q", got.Provenance.Sensor)
	}
}
