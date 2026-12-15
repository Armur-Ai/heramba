package strategy

import (
	"fmt"
	"time"
)

// The guardrail kernel (stream KERN) is the single deterministic chokepoint that
// EVERY proposed defensive action must cross before any enforcement. Its inputs
// are typed only: it reads a Recommendation's typed Action fields (type, scope,
// impact, duration, evidence refs) and nothing else. It never reads free text,
// model output, evidence notes, or attacker-controlled content — those cannot
// reach a decision input by construction (the taint boundary lives upstream, and
// the Action struct exposes no field policy consults that an attacker populates).
//
// A kernel decision is one of four, each with machine-checkable reasons and a
// bound policy_version (H1-KERN-02):
//
//	allow          — policy permits AND posture is enforce AND budget has room:
//	                 the kernel mints an AuthorizedAction (the only mint site).
//	deny           — policy forbids, or the blast-radius budget would be breached.
//	need_approval  — policy permits but impact requires a human; no action minted.
//	dry_run_only   — policy permits but posture is observe/shadow: validated,
//	                 never enforced (the OBSERVE-safe default, invariant 6).
//
// Because AuthorizedAction is unforgeable outside this package and is minted only
// here, no enforcement path can obtain an authorised action without passing the
// kernel (H1-KERN-04 / H1-ACT-06).
type Kernel struct {
	policy Policy
	mode   Mode
	budget *BlastBudget // optional; nil = no blast-radius budget
	now    Clock
}

// NewKernel builds a guardrail kernel over a policy, an enforcement posture, and
// an optional blast-radius budget. ModeShadow (the OBSERVE-safe default) makes
// every policy-permitted action dry-run-only; ModeEnforce lets the kernel mint
// authorisations. A nil budget means no aggregate blast-radius cap.
func NewKernel(policy Policy, mode Mode, budget *BlastBudget) *Kernel {
	return &Kernel{
		policy: policy,
		mode:   mode,
		budget: budget,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

// SetClock overrides the kernel's clock (tests).
func (k *Kernel) SetClock(c Clock) { k.now = c }

// PolicyVersion returns the version stamped onto this kernel's decisions.
func (k *Kernel) PolicyVersion() string { return k.policy.PolicyVersion() }

// KernelResult is the outcome of authorising a recommendation: the machine-
// checkable KernelDecision, the underlying policy Decision (for audit), and —
// only when the verdict is allow — the minted AuthorizedAction.
type KernelResult struct {
	Decision       KernelDecision
	PolicyDecision Decision
	// Authorized is non-nil only when Decision.Verdict == VerdictAllow. It is the
	// sole enforceable token, and only the kernel can produce it.
	Authorized *AuthorizedAction
}

// Authorize runs a recommendation through the kernel under its configured
// posture. It is the public chokepoint for routine (non-operator-approved)
// proposals.
func (k *Kernel) Authorize(rec Recommendation) KernelResult {
	return k.decide(rec, k.mode, false, "")
}

// AuthorizeApproved runs a recommendation through the kernel as though an
// operator has satisfied its approval requirement. A hard policy deny still
// denies — approval can only lift a need_approval, never override a deny — and
// the posture/budget gates still apply.
func (k *Kernel) AuthorizeApproved(rec Recommendation, approver string) KernelResult {
	return k.decide(rec, k.mode, true, approver)
}

// policyReasons projects a policy Decision's codes+text into machine-checkable
// kernel Reasons, preserving order.
func policyReasons(d Decision) []Reason {
	out := make([]Reason, 0, len(d.Codes))
	for i, c := range d.Codes {
		detail := ""
		if i < len(d.Reasons) {
			detail = d.Reasons[i]
		}
		out = append(out, Reason{Code: c, Detail: detail})
	}
	return out
}

// decide is the deterministic core. posture is the EFFECTIVE posture (callers
// such as the engine may force observe when disabled); approved indicates an
// operator has satisfied the approval requirement.
func (k *Kernel) decide(rec Recommendation, posture Mode, approved bool, approver string) KernelResult {
	a := rec.Proposed()
	pdec := k.policy.Evaluate(a)
	ver := k.policy.PolicyVersion()
	res := KernelResult{PolicyDecision: pdec}
	kd := KernelDecision{PolicyVersion: ver}

	allow := false
	switch pdec.Verdict {
	case VerdictDeny:
		kd.Verdict = VerdictDeny
		kd.Reasons = policyReasons(pdec)
	case VerdictNeedApproval:
		if approved {
			allow = true
		} else {
			kd.Verdict = VerdictNeedApproval
			kd.Reasons = policyReasons(pdec)
		}
	case VerdictAllow:
		allow = true
	default:
		// Unknown policy verdict: fail closed.
		kd.Verdict = VerdictDeny
		kd.Reasons = []Reason{{Code: ReasonTypeNotAllowed, Detail: "unknown policy verdict (fail-closed)"}}
	}

	if !allow {
		res.Decision = kd
		return res
	}

	// Build the base allow reasons (used by allow, dry-run, and budget-deny).
	base := make([]Reason, 0, 2)
	if approved && pdec.Verdict == VerdictNeedApproval {
		base = append(base, Reason{Code: ReasonApprovedByOperator, Detail: "approval requirement satisfied by " + approver})
	}
	if pdec.HasCode(ReasonWithinPolicy) {
		base = append(base, Reason{Code: ReasonWithinPolicy, Detail: "type allowed, scope bounded, impact below approval threshold"})
	} else {
		base = append(base, Reason{Code: ReasonWithinPolicy, Detail: "authorised after operator approval"})
	}

	// Posture gate: observe/shadow never enforces.
	if posture != ModeEnforce {
		kd.Verdict = VerdictDryRunOnly
		kd.Reasons = append(base, Reason{Code: ReasonObservePosture, Detail: "posture is observe/shadow: validated, not enforced"})
		res.Decision = kd
		return res
	}

	// Blast-radius budget gate: only enforced actions consume it.
	if ok, used := k.budget.Reserve(a.Scope, a.Impact); !ok {
		kd.Verdict = VerdictDeny
		kd.Reasons = append(base, Reason{
			Code:   ReasonBudgetExceeded,
			Detail: fmt.Sprintf("blast-radius budget exhausted for scope (used weight %d before this %q-impact action)", used, a.Impact),
		})
		res.Decision = kd
		return res
	}

	// Authorised: mint the sole enforceable token.
	kd.Verdict = VerdictAllow
	kd.Reasons = base
	aa := AuthorizedAction{
		minted:        true,
		action:        a,
		decision:      kd,
		policyVersion: ver,
		authorizedAt:  k.now(),
	}
	res.Authorized = &aa
	res.Decision = kd
	return res
}
