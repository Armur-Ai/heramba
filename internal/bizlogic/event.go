package bizlogic

import (
	"strings"

	"github.com/Armur-Ai/heramba/internal/event"
)

// Sensor is the provenance tag bizlogic findings carry into the intelligence
// plane, so an operator can tell an authorization/sequence violation apart from
// an edge or deception detection at the evidence layer.
const Sensor = "bizlogic"

// severityFor ranks a finding by how load-bearing the broken invariant is. A
// BOLA/privilege violation is an authorization breach (medium); a workflow skip
// is a process-integrity violation (medium); an undocumented-surface probe is
// weaker corroborating signal (low).
func severityFor(k FindingKind) event.Severity {
	switch k {
	case FindingBOLA, FindingPrivilege:
		return event.SeverityMedium
	case FindingSequence:
		return event.SeverityMedium
	default: // FindingUnknownOp
		return event.SeverityLow
	}
}

// Event lifts a business-logic Finding into a data-plane event.Event so it
// flows through the existing alert/intel pipeline (internal/intel lifts it into
// internal/evidence). The finding is a *deterministic structural* detection —
// it reasons about ownership and order, not payloads — so it carries high (but
// not deception-grade 1.0) confidence. The actor is used as the correlation
// source key: an authenticated actor id is a stronger, honester grouping key
// than an IP, and it is labelled as such rather than asserted to be an identity.
func (f Finding) Event() event.Event {
	e := event.New(event.KindProbe, severityFor(f.Kind), f.ActorID, f.Path, f.Explanation).
		WithLabel("sensor", Sensor).
		WithLabel("bizlogic_kind", string(f.Kind)).
		WithLabel("method", f.Method).
		WithLabel("source_kind", "actor").
		WithLabel("sequence", strings.Join(f.Sequence, ">"))
	if f.OpID != "" {
		e = e.WithLabel("op_id", f.OpID)
	}
	if !f.Time.IsZero() {
		e.Time = f.Time.UTC()
	}
	// Deterministic structural violation: high confidence, not certainty.
	e.Confidence = 0.9
	return e
}

// Events lifts a batch of findings in order.
func Events(fs []Finding) []event.Event {
	out := make([]event.Event, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Event())
	}
	return out
}
