package strategy

import "testing"

func TestKernelDecisionReasonAccessors(t *testing.T) {
	d := KernelDecision{
		Verdict:       VerdictDeny,
		PolicyVersion: "test/v1",
		Reasons: []Reason{
			{Code: ReasonUnboundedScope, Detail: "no subject"},
			{Code: ReasonNoEvidence, Detail: "nothing cited"},
		},
	}
	if !d.Has(ReasonUnboundedScope) || !d.Has(ReasonNoEvidence) {
		t.Fatalf("Has failed to find present codes: %v", d.Codes())
	}
	if d.Has(ReasonWithinPolicy) {
		t.Fatal("Has reported an absent code")
	}
	if got := d.Codes(); len(got) != 2 || got[0] != ReasonUnboundedScope || got[1] != ReasonNoEvidence {
		t.Fatalf("Codes out of order or wrong: %v", got)
	}
}

func TestKernelDecisionAllowedOnlyForAllow(t *testing.T) {
	cases := map[Verdict]bool{
		VerdictAllow:        true,
		VerdictDeny:         false,
		VerdictNeedApproval: false,
		VerdictDryRunOnly:   false,
	}
	for v, want := range cases {
		d := KernelDecision{Verdict: v}
		if d.Allowed() != want {
			t.Fatalf("verdict %q: Allowed()=%v want %v", v, d.Allowed(), want)
		}
	}
}

// VerdictDryRunOnly must be distinct from the three policy-layer verdicts so no
// consumer can confuse "policy allows" with "kernel will enforce".
func TestDryRunOnlyIsDistinct(t *testing.T) {
	for _, v := range []Verdict{VerdictAllow, VerdictDeny, VerdictNeedApproval} {
		if VerdictDryRunOnly == v {
			t.Fatalf("dry_run_only collides with %q", v)
		}
	}
}
