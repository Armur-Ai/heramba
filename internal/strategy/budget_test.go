package strategy

import "testing"

func TestImpactWeightOrdering(t *testing.T) {
	if !(ImpactWeight(ImpactNone) == 0 &&
		ImpactWeight(ImpactLow) < ImpactWeight(ImpactMedium) &&
		ImpactWeight(ImpactMedium) < ImpactWeight(ImpactHigh)) {
		t.Fatalf("weights not strictly ordered: none=%d low=%d med=%d high=%d",
			ImpactWeight(ImpactNone), ImpactWeight(ImpactLow), ImpactWeight(ImpactMedium), ImpactWeight(ImpactHigh))
	}
	// Super-additive: one high dominates several mediums.
	if ImpactWeight(ImpactHigh) <= 2*ImpactWeight(ImpactMedium) {
		t.Fatalf("high impact weight %d not super-additive over medium %d", ImpactWeight(ImpactHigh), ImpactWeight(ImpactMedium))
	}
}

// An unknown impact must fail closed to the most expensive weight so it can
// never be cheaply slipped past a budget.
func TestImpactWeightUnknownFailsClosed(t *testing.T) {
	if ImpactWeight(Impact("made-up")) != ImpactWeight(ImpactHigh) {
		t.Fatalf("unknown impact weight = %d, want high weight %d", ImpactWeight(Impact("made-up")), ImpactWeight(ImpactHigh))
	}
}
