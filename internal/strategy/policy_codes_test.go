package strategy

import (
	"testing"
	"time"
)

// Every policy decision must now carry a machine-checkable code matching its
// verdict, so the kernel can map it without inspecting human text.
func TestEvaluateEmitsMachineCheckableCodes(t *testing.T) {
	p := DefaultPolicy()

	cases := []struct {
		name    string
		action  Action
		verdict Verdict
		code    ReasonCode
	}{
		{
			name:    "disallowed type",
			action:  NewAction("delete_everything", Scope{SourceKey: "x"}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...),
			verdict: VerdictDeny,
			code:    ReasonTypeNotAllowed,
		},
		{
			name:    "unbounded scope",
			action:  NewAction(ActionRateLimit, Scope{}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...),
			verdict: VerdictDeny,
			code:    ReasonUnboundedScope,
		},
		{
			name:    "no evidence",
			action:  NewAction(ActionRateLimit, Scope{SourceKey: "x"}, ImpactLow, time.Minute, "planner"),
			verdict: VerdictDeny,
			code:    ReasonNoEvidence,
		},
		{
			name:    "duration over cap",
			action:  NewAction(ActionRateLimit, Scope{SourceKey: "x"}, ImpactLow, 2*time.Hour, "planner").WithEvidence(ev()...),
			verdict: VerdictDeny,
			code:    ReasonDurationExceedsMax,
		},
		{
			name:    "non-positive duration",
			action:  NewAction(ActionRateLimit, Scope{SourceKey: "x"}, ImpactLow, 0, "planner").WithEvidence(ev()...),
			verdict: VerdictDeny,
			code:    ReasonNonPositiveDuration,
		},
		{
			name:    "needs approval",
			action:  NewAction(ActionRestrictSession, Scope{SessionID: "s1"}, ImpactMedium, time.Minute, "planner").WithEvidence(ev()...),
			verdict: VerdictNeedApproval,
			code:    ReasonImpactNeedsApproval,
		},
		{
			name:    "within policy",
			action:  NewAction(ActionRateLimit, Scope{SourceKey: "x"}, ImpactLow, time.Minute, "planner").WithEvidence(ev()...),
			verdict: VerdictAllow,
			code:    ReasonWithinPolicy,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := p.Evaluate(tc.action)
			if d.Verdict != tc.verdict {
				t.Fatalf("verdict = %q, want %q", d.Verdict, tc.verdict)
			}
			if !d.HasCode(tc.code) {
				t.Fatalf("missing code %q; got %v", tc.code, d.Codes)
			}
			if len(d.Codes) != len(d.Reasons) {
				t.Fatalf("codes/reasons length mismatch: %d vs %d", len(d.Codes), len(d.Reasons))
			}
		})
	}
}

func TestPolicyVersionDefault(t *testing.T) {
	if got := DefaultPolicy().PolicyVersion(); got != "default/v1" {
		t.Fatalf("default policy version = %q", got)
	}
	if got := (Policy{}).PolicyVersion(); got != "unversioned" {
		t.Fatalf("empty policy version = %q, want unversioned", got)
	}
}
