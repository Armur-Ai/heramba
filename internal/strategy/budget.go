package strategy

// Blast-radius budget (H1-ACT-05). Individually-permissible actions can still do
// collective harm: ten "low-impact" rate limits on ten sessions of one real
// customer is a denial of service in aggregate. A blast-radius budget caps the
// total impact the kernel will authorise per scope subject within a sliding time
// window, so a sequence of actions that each pass policy cannot collectively
// exceed a configured limit. The budget is consulted by the kernel ONLY for
// actions it would otherwise authorise, and only enforced (not dry-run) actions
// consume it.

// impactWeight maps an Impact to an integer cost. These weights are the budget's
// unit of account: higher-impact actions spend more of a window's allowance.
// Weights are deliberately super-additive (high > 2*medium) so that one
// high-impact action dominates a window the way it dominates real blast radius.
var impactWeight = map[Impact]int{
	ImpactNone:   0,
	ImpactLow:    1,
	ImpactMedium: 4,
	ImpactHigh:   16,
}

// ImpactWeight returns the budget cost of an impact level. An unknown impact is
// treated as the most expensive known level (fail-closed: an unrecognised
// impact must never be cheap).
func ImpactWeight(i Impact) int {
	if w, ok := impactWeight[i]; ok {
		return w
	}
	return impactWeight[ImpactHigh]
}
