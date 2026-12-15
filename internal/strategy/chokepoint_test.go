package strategy

import (
	"errors"
	"testing"
	"time"
)

// H1-KERN-04: no enforcement path can obtain an authorised action without
// passing the kernel. We prove this behaviourally at the single enforcement
// entrypoint: an action that did NOT come from the kernel cannot be enforced.

// An unminted (zero-value) AuthorizedAction — the only kind code outside this
// package can build — is refused before the executor is touched.
func TestEnforceRefusesUnmintedAction(t *testing.T) {
	exec := NewRecordingExecutor()
	var forged AuthorizedAction // zero value: not minted by the kernel
	if _, err := Enforce(exec, forged); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("unminted action enforced, err = %v", err)
	}
	if exec.ActiveCount() != 0 {
		t.Fatal("executor was touched for an unauthorised action")
	}
}

// An action a proposer tried to dress up as authorised still cannot be enforced:
// even a Recommendation of a perfectly valid action is inert until the kernel
// mints it. There is no way to construct a minted AuthorizedAction from a
// Recommendation except through the kernel.
func TestRecommendationCannotBeEnforcedDirectly(t *testing.T) {
	exec := NewRecordingExecutor()
	// Build a minted action only via the kernel; confirm the ONLY route works.
	k := NewKernel(DefaultPolicy(), ModeEnforce, nil)
	res := k.Authorize(lowRL("1.2.3.4"))
	if res.Authorized == nil {
		t.Fatal("kernel did not mint for a valid enforce-mode action")
	}
	tok, err := Enforce(exec, *res.Authorized)
	if err != nil {
		t.Fatalf("enforcing a kernel-minted action failed: %v", err)
	}
	if exec.ActiveCount() != 1 {
		t.Fatal("kernel-minted action did not reach the executor")
	}
	// Reversal shares the chokepoint: an unminted action cannot roll back.
	var forged AuthorizedAction
	if err := ReverseAuthorized(exec, forged, tok); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("unminted reversal allowed: %v", err)
	}
	if err := ReverseAuthorized(exec, *res.Authorized, tok); err != nil {
		t.Fatalf("legitimate reversal failed: %v", err)
	}
	if exec.ActiveCount() != 0 {
		t.Fatal("reversal did not reach the executor")
	}
}

// Shadow posture yields no authorisation, so there is nothing to enforce — the
// OBSERVE-safe default cannot be bypassed by calling Enforce.
func TestShadowPostureProducesNothingToEnforce(t *testing.T) {
	k := NewKernel(DefaultPolicy(), ModeShadow, nil)
	res := k.Authorize(Recommend(NewAction(ActionRateLimit, Scope{SourceKey: "x"}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...)))
	if res.Authorized != nil {
		t.Fatal("shadow posture minted an authorisation")
	}
}
