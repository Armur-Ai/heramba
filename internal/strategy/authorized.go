package strategy

import "time"

// AuthorizedAction is an action the guardrail kernel has authorised for
// enforcement. It is the ONLY token the enforcement path accepts, and it cannot
// be constructed outside this package: every field is unexported and there is no
// exported constructor or setter. The unexported `minted` marker is set to true
// only by the kernel's mint path, so a zero-value AuthorizedAction (the only
// kind external code can create) is never authorised.
//
// This is the type-level single-chokepoint guarantee (H1-KERN-04 / H1-ACT-06):
// because no code outside package strategy can produce a minted
// AuthorizedAction, and the enforcement path (Enforce) refuses an unminted one,
// there is no way to reach enforcement without passing the kernel. Probabilistic
// or attacker-influenced output can at most produce a Recommendation, which is
// inert.
type AuthorizedAction struct {
	minted        bool
	action        Action
	decision      KernelDecision
	policyVersion string
	authorizedAt  time.Time
}

// Action returns a copy of the authorised action. Mutating it does not affect
// the authorisation.
func (a AuthorizedAction) Action() Action { return a.action }

// Decision returns the kernel decision that authorised this action. Its verdict
// is always VerdictAllow for a minted AuthorizedAction.
func (a AuthorizedAction) Decision() KernelDecision { return a.decision }

// PolicyVersion returns the policy version that authorised this action, for
// audit.
func (a AuthorizedAction) PolicyVersion() string { return a.policyVersion }

// AuthorizedAt returns when the kernel authorised the action.
func (a AuthorizedAction) AuthorizedAt() time.Time { return a.authorizedAt }

// IsAuthorized reports whether this is a genuine kernel-minted authorisation.
// A zero-value AuthorizedAction (all an outside caller can build) returns false.
func (a AuthorizedAction) IsAuthorized() bool { return a.minted }
