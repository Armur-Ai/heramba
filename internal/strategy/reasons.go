package strategy

// This file defines the guardrail kernel's machine-checkable decision contract
// (H1-KERN-02). A kernel decision is not a free-text explanation: every reason
// carries a stable, enumerated Code that downstream code (audit, metrics,
// policy tests) can assert on without string-matching. Human-readable Detail is
// carried alongside for operators, but it is never the thing a machine trusts.

// VerdictDryRunOnly is the fourth kernel verdict, alongside the policy-layer
// VerdictAllow / VerdictDeny / VerdictNeedApproval. It means: policy would
// permit this action, but the kernel's posture is observe/shadow, so the action
// is validated and may be dry-run but MUST NOT be enforced. It is the
// OBSERVE-safe default outcome (invariant 6): an allowed action never silently
// becomes an enforced one just because policy said yes.
const VerdictDryRunOnly Verdict = "dry_run_only"

// ReasonCode is a closed, stable enumeration of why the kernel reached a
// decision. Codes never get reused with a different meaning; machine consumers
// (tests, audit, dashboards) branch on these, not on Detail text.
type ReasonCode string

const (
	// Denials.
	ReasonTypeNotAllowed      ReasonCode = "type_not_allowed"      // action type outside the closed allow-set
	ReasonUnboundedScope      ReasonCode = "unbounded_scope"       // scope names zero or multiple subjects
	ReasonNoEvidence          ReasonCode = "no_evidence"           // state-changing action cites no evidence
	ReasonNonPositiveDuration ReasonCode = "non_positive_duration" // state-changing action has duration <= 0
	ReasonDurationExceedsMax  ReasonCode = "duration_exceeds_max"  // duration over policy cap
	ReasonBudgetExceeded      ReasonCode = "blast_radius_exceeded" // aggregate impact would breach a blast-radius budget

	// Approval / posture.
	ReasonImpactNeedsApproval ReasonCode = "impact_needs_approval" // impact at/above the approval threshold
	ReasonApprovedByOperator  ReasonCode = "approved_by_operator"  // approval requirement satisfied by a named operator
	ReasonObservePosture      ReasonCode = "observe_posture"       // policy allows but posture is observe/shadow (dry-run only)

	// Allow.
	ReasonWithinPolicy ReasonCode = "within_policy" // type allowed, scope bounded, impact below threshold
)

// Reason is one machine-checkable justification: a stable Code plus optional
// human-readable Detail. Detail is advisory only — never a trust input.
type Reason struct {
	Code   ReasonCode `json:"code"`
	Detail string     `json:"detail,omitempty"`
}

// KernelDecision is the guardrail kernel's deterministic verdict for a proposed
// action. Unlike the policy-layer Decision, it carries (a) the fourth
// dry-run-only verdict and (b) a bound policy_version, so an audit record can
// always answer "which policy produced this?" (H1-KERN-02). Reasons are always
// non-empty for every verdict — there is no such thing as an un-reasoned
// decision (the property enforced by H1-KERN-03).
type KernelDecision struct {
	Verdict       Verdict  `json:"verdict"`
	Reasons       []Reason `json:"reasons"`
	PolicyVersion string   `json:"policy_version"`
}

// Has reports whether the decision cites a given reason code. This is the
// machine-checkable accessor callers use instead of scanning text.
func (d KernelDecision) Has(code ReasonCode) bool {
	for _, r := range d.Reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}

// Codes returns just the reason codes, in order, for compact assertions.
func (d KernelDecision) Codes() []ReasonCode {
	out := make([]ReasonCode, 0, len(d.Reasons))
	for _, r := range d.Reasons {
		out = append(out, r.Code)
	}
	return out
}

// Allowed reports whether the verdict authorises enforcement. Only VerdictAllow
// does; dry-run-only, need-approval, and deny do not. This is the single
// predicate the mint path keys on.
func (d KernelDecision) Allowed() bool { return d.Verdict == VerdictAllow }
