package strategy

import "errors"

// ErrNotAuthorized is returned when something tries to enforce an action that
// the kernel did not mint. It is the fail-closed guard at the enforcement
// boundary (invariant 6).
var ErrNotAuthorized = errors.New("strategy: action was not authorised by the guardrail kernel")

// Enforce is the single guarded entrypoint from an AuthorizedAction to a real
// external effect. It REQUIRES a kernel-minted AuthorizedAction: a zero-value or
// otherwise unminted one (the only kind constructible outside this package) is
// refused with ErrNotAuthorized before the executor is ever touched.
//
// Together with the fact that AuthorizedAction can only be minted inside the
// kernel, this closes the loop on H1-KERN-04 / H1-ACT-06: there is no code path
// that reaches exec.Enforce without first passing the kernel. Probabilistic or
// attacker-influenced output can at most yield a Recommendation, which Enforce
// does not accept.
func Enforce(exec Executor, aa AuthorizedAction) (rollbackToken string, err error) {
	if !aa.IsAuthorized() {
		return "", ErrNotAuthorized
	}
	if exec == nil {
		return "", errors.New("strategy: no executor configured")
	}
	return exec.Enforce(aa.action)
}

// ReverseAuthorized rolls back a previously enforced authorised action. It too
// refuses an unminted authorisation, so the reversal path shares the same
// chokepoint guarantee.
func ReverseAuthorized(exec Executor, aa AuthorizedAction, token string) error {
	if !aa.IsAuthorized() {
		return ErrNotAuthorized
	}
	if exec == nil {
		return errors.New("strategy: no executor configured")
	}
	return exec.Rollback(aa.action, token)
}
