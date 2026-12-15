package strategy

import (
	"testing"
	"time"
)

func lowRL(src string) Recommendation {
	return Recommend(NewAction(ActionRateLimit, Scope{SourceKey: src}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...))
}

func TestKernelDenyCarriesPolicyReasonAndVersion(t *testing.T) {
	k := NewKernel(DefaultPolicy(), ModeEnforce, nil)
	// Unbounded scope → policy deny → kernel deny.
	rec := Recommend(NewAction(ActionRateLimit, Scope{}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...))
	res := k.Authorize(rec)
	if res.Decision.Verdict != VerdictDeny {
		t.Fatalf("verdict = %q, want deny", res.Decision.Verdict)
	}
	if !res.Decision.Has(ReasonUnboundedScope) {
		t.Fatalf("missing unbounded_scope reason: %v", res.Decision.Codes())
	}
	if res.Decision.PolicyVersion != "default/v1" {
		t.Fatalf("policy version = %q", res.Decision.PolicyVersion)
	}
	if res.Authorized != nil {
		t.Fatal("deny minted an authorised action")
	}
}

func TestKernelEnforceMintsAuthorizedAction(t *testing.T) {
	base := time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC)
	k := NewKernel(DefaultPolicy(), ModeEnforce, nil)
	k.SetClock(func() time.Time { return base })

	res := k.Authorize(lowRL("1.2.3.4"))
	if res.Decision.Verdict != VerdictAllow {
		t.Fatalf("verdict = %q, want allow (%v)", res.Decision.Verdict, res.Decision.Codes())
	}
	if res.Authorized == nil {
		t.Fatal("allow did not mint an authorised action")
	}
	aa := *res.Authorized
	if !aa.IsAuthorized() {
		t.Fatal("minted action not marked authorised")
	}
	if aa.PolicyVersion() != "default/v1" || aa.AuthorizedAt() != base {
		t.Fatalf("authorised action metadata wrong: ver=%q at=%v", aa.PolicyVersion(), aa.AuthorizedAt())
	}
	if !aa.Decision().Has(ReasonWithinPolicy) {
		t.Fatalf("authorised action decision missing within_policy: %v", aa.Decision().Codes())
	}
}

func TestKernelShadowIsDryRunOnly(t *testing.T) {
	k := NewKernel(DefaultPolicy(), ModeShadow, nil)
	res := k.Authorize(lowRL("1.2.3.4"))
	if res.Decision.Verdict != VerdictDryRunOnly {
		t.Fatalf("verdict = %q, want dry_run_only", res.Decision.Verdict)
	}
	if res.Authorized != nil {
		t.Fatal("shadow posture minted an authorised action")
	}
	if !res.Decision.Has(ReasonObservePosture) || !res.Decision.Has(ReasonWithinPolicy) {
		t.Fatalf("dry-run decision missing expected reasons: %v", res.Decision.Codes())
	}
}

func TestKernelNeedApprovalMintsNothing(t *testing.T) {
	k := NewKernel(DefaultPolicy(), ModeEnforce, nil)
	rec := Recommend(NewAction(ActionRestrictSession, Scope{SessionID: "s1"}, ImpactMedium, time.Minute, "planner").WithEvidence(ev()...))
	res := k.Authorize(rec)
	if res.Decision.Verdict != VerdictNeedApproval {
		t.Fatalf("verdict = %q, want need_approval", res.Decision.Verdict)
	}
	if res.Authorized != nil {
		t.Fatal("need_approval minted an authorised action")
	}
	if !res.Decision.Has(ReasonImpactNeedsApproval) {
		t.Fatalf("missing impact_needs_approval reason: %v", res.Decision.Codes())
	}
}

func TestKernelApprovedMintsUnderEnforce(t *testing.T) {
	k := NewKernel(DefaultPolicy(), ModeEnforce, nil)
	rec := Recommend(NewAction(ActionRestrictSession, Scope{SessionID: "s1"}, ImpactMedium, time.Minute, "planner").WithEvidence(ev()...))
	res := k.AuthorizeApproved(rec, "alice")
	if res.Decision.Verdict != VerdictAllow || res.Authorized == nil {
		t.Fatalf("approved medium action not authorised: %v", res.Decision.Codes())
	}
	if !res.Decision.Has(ReasonApprovedByOperator) {
		t.Fatalf("missing approved_by_operator reason: %v", res.Decision.Codes())
	}
}

// Approval can lift a need_approval but can NEVER override a hard deny.
func TestKernelApprovalCannotOverrideDeny(t *testing.T) {
	k := NewKernel(DefaultPolicy(), ModeEnforce, nil)
	// Disallowed type is a hard deny.
	rec := Recommend(NewAction("delete_everything", Scope{SourceKey: "x"}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...))
	res := k.AuthorizeApproved(rec, "alice")
	if res.Decision.Verdict != VerdictDeny || res.Authorized != nil {
		t.Fatalf("approval overrode a hard deny: %v", res.Decision.Verdict)
	}
}
