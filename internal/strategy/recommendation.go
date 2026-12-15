package strategy

// This file draws the type-level line between a *recommendation* (inert) and an
// *authorised action* (enforceable), the heart of H1-ACT-07 and H1-ACT-06.
//
// A Recommendation is what any proposer produces — the deterministic planner, an
// operator's automation, or an AI assistant. It is pure data: it carries no
// authority and has no method that causes an external effect. The ONLY way to
// obtain an enforceable AuthorizedAction is to pass a Recommendation through the
// guardrail kernel (see kernel.go), which applies deterministic policy and the
// blast-radius budget first. Probabilistic output therefore can never bypass the
// deterministic constraint: the enforcement path does not accept a
// Recommendation, only a kernel-minted AuthorizedAction, and that type cannot be
// constructed outside this package.

// Recommendation is an inert proposal to take a defensive action. It wraps a
// typed Action but exposes no way to enforce it. Holding a Recommendation grants
// no capability whatsoever — it is a suggestion the kernel may or may not
// authorise.
type Recommendation struct {
	// action is unexported so a Recommendation is only ever built through
	// Recommend, keeping the proposed action immutable from outside once wrapped.
	action Action
}

// Recommend wraps a proposed Action as an inert Recommendation. This is how a
// planner, operator, or AI assistant hands a proposal to the kernel. It performs
// no validation and confers no authority.
func Recommend(a Action) Recommendation { return Recommendation{action: a} }

// Proposed returns a read-only copy of the proposed action for inspection,
// logging, or dry-run display. Mutating the returned value has no effect on the
// Recommendation.
func (r Recommendation) Proposed() Action { return r.action }

// Type reports the proposed action's type without exposing the whole action.
func (r Recommendation) Type() ActionType { return r.action.Type }

// Recommendations wraps a slice of proposed actions (e.g. a planner's Plan
// output) as inert recommendations in order.
func Recommendations(actions ...Action) []Recommendation {
	out := make([]Recommendation, 0, len(actions))
	for _, a := range actions {
		out = append(out, Recommend(a))
	}
	return out
}
