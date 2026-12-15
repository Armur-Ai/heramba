package strategy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// A kernel decision is an audit record: its JSON shape must be stable and carry
// the machine-checkable fields (verdict, reason codes, policy_version) so a sink
// or dashboard can consume it without string-matching human text.
func TestKernelDecisionJSONStable(t *testing.T) {
	k := NewKernel(DefaultPolicy(), ModeEnforce, nil)
	res := k.Authorize(lowRL("1.2.3.4"))

	raw, err := json.Marshal(res.Decision)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(raw)
	for _, want := range []string{`"verdict":"allow"`, `"policy_version":"default/v1"`, `"code":"within_policy"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("decision JSON missing %q: %s", want, s)
		}
	}

	var round KernelDecision
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if round.Verdict != VerdictAllow || round.PolicyVersion != "default/v1" || !round.Has(ReasonWithinPolicy) {
		t.Fatalf("round-trip lost fields: %+v", round)
	}
}

// Operator approval cannot buy past an exhausted blast-radius budget: a medium
// action approved after the budget is spent is denied, not enforced.
func TestKernelApprovalStillRespectsBudget(t *testing.T) {
	budget := NewBlastBudget(time.Hour, ImpactWeight(ImpactMedium)) // room for exactly one medium
	k := NewKernel(DefaultPolicy(), ModeEnforce, budget)
	med := Recommend(NewAction(ActionRestrictSession, Scope{SessionID: "s1"}, ImpactMedium, time.Minute, "planner").WithEvidence(ev()...))

	// First approved medium mints and spends the budget.
	if res := k.AuthorizeApproved(med, "alice"); res.Decision.Verdict != VerdictAllow || res.Authorized == nil {
		t.Fatalf("first approved medium not authorised: %v", res.Decision.Codes())
	}
	// Second approved medium on the same subject is budget-denied despite approval.
	res := k.AuthorizeApproved(med, "alice")
	if res.Decision.Verdict != VerdictDeny || !res.Decision.Has(ReasonBudgetExceeded) {
		t.Fatalf("approved action bypassed an exhausted budget: %v %v", res.Decision.Verdict, res.Decision.Codes())
	}
	if res.Authorized != nil {
		t.Fatal("budget-denied approved action still minted")
	}
}
