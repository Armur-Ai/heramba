package invariant

// RemediationStatus tracks where a violation sits in its remediation lifecycle.
// It travels on every emitted violation so an operator (or the UI) can tell an
// open, un-actioned violation from one already being fixed or deliberately
// accepted. It is customer/operator-managed state, never inferred by Heramba:
// Heramba reports that a property does not hold; a human (or a change-management
// integration) owns what is being done about it.
//
// The set is closed and ordered from "nothing done" to terminal states, so a UI
// can render it predictably.
type RemediationStatus string

const (
	// RemediationOpen is the default for a newly observed violation: the
	// property does not hold and no remediation has started.
	RemediationOpen RemediationStatus = "open"
	// RemediationAcknowledged means an operator has seen the violation.
	RemediationAcknowledged RemediationStatus = "acknowledged"
	// RemediationInProgress means a fix is under way.
	RemediationInProgress RemediationStatus = "in_progress"
	// RemediationResolved means the violation has been remediated and is
	// expected to hold on the next evaluation.
	RemediationResolved RemediationStatus = "resolved"
	// RemediationRiskAccepted means an operator has accepted the risk without a
	// fix; it is distinct from an exception, which suppresses evaluation itself.
	RemediationRiskAccepted RemediationStatus = "risk_accepted"
	// RemediationSuppressed means a customer-defined exception matched, so the
	// would-be violation did not alarm. It is set by the evaluator, not an
	// operator.
	RemediationSuppressed RemediationStatus = "suppressed"
)

// Valid reports whether s is one of the known remediation statuses.
func (s RemediationStatus) Valid() bool {
	switch s {
	case RemediationOpen, RemediationAcknowledged, RemediationInProgress,
		RemediationResolved, RemediationRiskAccepted, RemediationSuppressed:
		return true
	default:
		return false
	}
}

// Terminal reports whether the status is an end state needing no further action.
func (s RemediationStatus) Terminal() bool {
	switch s {
	case RemediationResolved, RemediationRiskAccepted, RemediationSuppressed:
		return true
	default:
		return false
	}
}

// String returns the status's stable wire label.
func (s RemediationStatus) String() string { return string(s) }
