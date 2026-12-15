package strategy

import (
	"testing"
	"time"
)

func TestRecommendationIsInert(t *testing.T) {
	a := NewAction(ActionRateLimit, Scope{SourceKey: "x"}, ImpactLow, time.Minute, "llm:evil").WithEvidence(ev()...)
	r := Recommend(a)

	if r.Type() != ActionRateLimit {
		t.Fatalf("Type() = %q", r.Type())
	}
	if r.Proposed().ID != a.ID {
		t.Fatal("Proposed() did not round-trip the action")
	}
	// Mutating the returned copy must not change the wrapped proposal.
	p := r.Proposed()
	p.Impact = ImpactHigh
	if r.Proposed().Impact != ImpactLow {
		t.Fatal("Recommendation proposal is mutable from outside")
	}
}

func TestRecommendationsWrapsInOrder(t *testing.T) {
	p := DefaultPlanner()
	actions := p.Plan(Situation{SourceKey: "2.2.2.2", SessionID: "s1", AgenticScore: 0.9, DeceptionHit: true, HighSeverityCount: 4, Evidence: ev()})
	recs := Recommendations(actions...)
	if len(recs) != len(actions) {
		t.Fatalf("wrapped %d recs from %d actions", len(recs), len(actions))
	}
	for i := range actions {
		if recs[i].Type() != actions[i].Type {
			t.Fatalf("rec %d type %q != action %q", i, recs[i].Type(), actions[i].Type)
		}
	}
}
