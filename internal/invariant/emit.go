package invariant

import (
	"fmt"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

// Sensor is the evidence sensor name this subsystem stamps on every record it
// emits, so an invariant violation is auditable back to the invariant evaluator.
const Sensor = "invariant"

// Violation is an evidence-ready record of an invariant that does not hold for a
// subject. It embeds the deterministic Result and adds the evaluation time, a
// remediation-status field, and — when a customer-defined exception matched —
// the exception that suppressed the alarm. It is what the evaluator produces and
// the emitter consumes.
type Violation struct {
	Result
	// At is when the evaluation ran.
	At time.Time
	// Remediation is the lifecycle status carried with the violation. A freshly
	// observed violation is RemediationOpen; a suppressed one is
	// RemediationSuppressed.
	Remediation RemediationStatus
	// Exception is the matching customer-defined exception, if the violation was
	// suppressed; nil otherwise.
	Exception *Exception
}

// Suppressed reports whether a customer-defined exception suppressed this
// violation's alarm.
func (v Violation) Suppressed() bool { return v.Exception != nil }

// Emitter turns an invariant violation into evidence. It deliberately emits only
// an Observation (SecurityEvent) and a restating Fact: both say exactly which
// property failed for which subject and nothing more. It never emits a
// Hypothesis about who caused the violation or whether an attack occurred — a
// failing invariant is a deterministic fact about observed attributes, not
// evidence of identity or intent (invariants 5 and 10).
type Emitter struct {
	store *evidence.Store
}

// NewEmitter returns an Emitter writing to the given evidence store.
func NewEmitter(store *evidence.Store) *Emitter { return &Emitter{store: store} }

// EmitViolation records one violation as a SecurityEvent (the Observation) plus
// a Fact that restates it, and returns the Observation's ID.
//
// Two conditions produce no evidence and return ("", nil), by design and as
// defense-in-depth: a result that actually holds (nothing to report) and a
// suppressed violation (a matching exception means it must NOT alarm — the
// H4-INV-03 acceptance criterion). The suppression is still representable in the
// returned results for audit; it simply raises no alarm.
func (e *Emitter) EmitViolation(v Violation) (evidence.ID, error) {
	if !v.Violated() {
		return "", nil
	}
	if v.Suppressed() {
		return "", nil
	}

	at := v.At.UTC()
	prov := evidence.Provenance{
		Sensor:     Sensor,
		RawRef:     v.Subject.String(),
		ObservedAt: at,
		RecordedAt: time.Now().UTC(),
	}
	se := evidence.NewSecurityEvent(event.KindInvariantViolation, v.Severity, v.Subject.String(), prov)
	// Confidence 1.0 is honest: we deterministically evaluated the property and
	// it does not hold. It is confidence that the INVARIANT failed, never a
	// claim about who changed the environment or why.
	se.Confidence = 1.0
	se.Target = v.Subject.String()
	se.Detail = v.Detail
	remediation := v.Remediation
	if remediation == "" {
		remediation = RemediationOpen
	}
	se = se.WithAttr("invariant_id", v.InvariantID).
		WithAttr("invariant_name", v.Name).
		WithAttr("category", v.Category.String()).
		WithAttr("subject_kind", v.Subject.Kind).
		WithAttr("subject_id", v.Subject.ID).
		WithAttr("remediation_status", remediation.String())
	if err := e.store.PutEvent(se); err != nil {
		return "", err
	}

	stmt := fmt.Sprintf("security invariant %q (%s) does not hold for %s: %s",
		v.Name, v.InvariantID, v.Subject, v.Detail)
	fact := evidence.NewFact(stmt, se.ID)
	fact.Subject = v.Subject.String()
	fact.Predicate = "violates_invariant"
	fact.Object = v.InvariantID
	if err := e.store.PutFact(fact); err != nil {
		return se.ID, err
	}
	return se.ID, nil
}
