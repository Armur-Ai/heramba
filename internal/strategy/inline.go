package strategy

// Inline blast-radius accounting (H3-ENF-04 / H1-KERN-04).
//
// Some defensive effects are applied INLINE on the data path — the edge's
// static per-source rate limiter and its tarpit — without minting an
// AuthorizedAction, because the hot path cannot afford a full kernel round-trip
// per request. That is a deliberate performance choice, but it must not create
// a hole in the blast-radius accounting: a flood of individually-cheap inline
// throttles on one real customer is still aggregate harm, and the customer's
// blast-radius budget exists precisely to bound that.
//
// InlineBudgetAccountant lets those inline effects register their impact against
// the SAME *BlastBudget the guardrail kernel consults for minted actions. Shared
// by pointer, both the kernel (minted actions) and the edge (inline effects)
// draw down one pool, so the aggregate cap is complete. This file is additive —
// it does not modify the kernel, the budget algebra, or the mint path; it only
// reuses BlastBudget.Reserve.
//
// It never grants any authority: accounting an inline effect does not authorise
// it (the effect already happened or is config-driven and deny-by-default).

// InlineBudgetAccountant records inline effects against a shared blast-radius
// budget. A nil accountant or nil budget is treated as unlimited.
type InlineBudgetAccountant struct {
	budget *BlastBudget
}

// NewInlineAccountant builds an accountant over a budget. Pass the SAME
// *BlastBudget the kernel/engine uses so inline and minted effects share one cap.
func NewInlineAccountant(b *BlastBudget) *InlineBudgetAccountant {
	return &InlineBudgetAccountant{budget: b}
}

// scopeFor builds a Scope from a subject kind/id pair, matching the bounded
// subjects the budget keys on. An unknown kind yields an empty (unbounded)
// scope, which Reserve fails closed on.
func scopeFor(kind, id string) Scope {
	switch kind {
	case "source_key":
		return Scope{SourceKey: id}
	case "session_id":
		return Scope{SessionID: id}
	case "decoy_id":
		return Scope{DecoyID: id}
	default:
		return Scope{}
	}
}

// AccountInline registers an inline effect's impact against the shared budget
// for the bounded subject (subjectKind+subjectID, e.g. "source_key","1.2.3.4")
// at the given impact level ("none"/"low"/"medium"/"high"; an unrecognised level
// is charged as the most expensive, fail-closed). It returns whether the effect
// fits within the aggregate budget: a false result means the subject's (or the
// global) blast-radius cap is reached, so the caller should surface/escalate
// rather than keep silently auto-acting. A nil accountant or nil budget returns
// true (unlimited). A string level is used so the edge can depend on a tiny
// interface rather than the whole action vocabulary.
func (a *InlineBudgetAccountant) AccountInline(subjectKind, subjectID, impactLevel string) (ok bool) {
	if a == nil || a.budget == nil {
		return true
	}
	ok, _ = a.budget.Reserve(scopeFor(subjectKind, subjectID), Impact(impactLevel))
	return ok
}

// Used reports the aggregate impact weight currently charged to a subject in the
// shared budget's window (inline + minted). It is read-only.
func (a *InlineBudgetAccountant) Used(subjectKind, subjectID string) int {
	if a == nil || a.budget == nil {
		return 0
	}
	return a.budget.Used(scopeFor(subjectKind, subjectID))
}
