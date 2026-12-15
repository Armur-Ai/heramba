package integrity

import (
	"fmt"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

// Sensor is the evidence sensor name this subsystem stamps on every record it
// emits, so drift evidence is auditable back to the integrity collector.
const Sensor = "integrity"

// Emitter turns unauthorised drift into evidence. It deliberately emits only an
// Observation (SecurityEvent) and a restating Fact: both say exactly what
// changed and nothing more. It never emits a Hypothesis claiming who changed it
// or that an attack occurred — a drift is a cryptographic fact about bytes, not
// evidence of identity or intent (invariants 5 and 10).
type Emitter struct {
	store *evidence.Store
}

// NewEmitter returns an Emitter writing to the given evidence store.
func NewEmitter(store *evidence.Store) *Emitter { return &Emitter{store: store} }

// driftSeverity maps a protected-state category to an urgency. It is a fixed
// prioritisation of which state classes matter most to look at first; it makes
// no claim about cause.
func driftSeverity(cat Category) event.Severity {
	switch cat {
	case CategorySecurityPolicy, CategoryIdentityPermissions, CategoryToolPermissions:
		return event.SeverityHigh
	case CategoryInfraConfig, CategoryDeploymentManifest, CategoryApprovedSoftware, CategoryAgentConfig:
		return event.SeverityMedium
	default:
		return event.SeverityLow
	}
}

// EmitDrift records one drift change as a SecurityEvent (the Observation) plus a
// Fact that restates it (derived from the Observation). It returns the
// Observation's ID. baseVersion and at describe the baseline and the moment the
// drift was observed.
func (e *Emitter) EmitDrift(baseVersion int, c Change, at time.Time) (evidence.ID, error) {
	ref := c.Ref()
	prov := evidence.Provenance{
		Sensor:     Sensor,
		RawRef:     ref.String(),
		ObservedAt: at.UTC(),
		RecordedAt: time.Now().UTC(),
	}
	se := evidence.NewSecurityEvent(event.KindIntegrityDrift, driftSeverity(c.Category), ref.String(), prov)
	// Confidence 1.0 is honest here: we deterministically observed the hashes
	// differ. It is confidence that the bytes changed, NOT a claim about why.
	se.Confidence = 1.0
	se.Target = ref.String()
	se.Detail = c.Describe()
	se = se.WithAttr("category", c.Category.String()).
		WithAttr("key", c.Key).
		WithAttr("change_type", string(c.Type)).
		WithAttr("old_hash", c.OldHash).
		WithAttr("new_hash", c.NewHash).
		WithAttr("baseline_version", fmt.Sprintf("%d", baseVersion)).
		WithAttr("authorized", "false")
	if err := e.store.PutEvent(se); err != nil {
		return "", err
	}

	stmt := fmt.Sprintf("protected state %s drifted from baseline v%d with no authorised change: %s",
		ref, baseVersion, c.Describe())
	fact := evidence.NewFact(stmt, se.ID)
	fact.Subject = ref.String()
	fact.Predicate = "drifted_from_baseline"
	fact.Object = c.NewHash
	if err := e.store.PutFact(fact); err != nil {
		return se.ID, err
	}
	return se.ID, nil
}

// EmitEvaluation records every unauthorised drift in an evaluation. It returns
// the Observation IDs it wrote. Authorised deltas raise no evidence by design.
func (e *Emitter) EmitEvaluation(ev Evaluation) ([]evidence.ID, error) {
	var ids []evidence.ID
	for _, c := range ev.Drift {
		id, err := e.EmitDrift(ev.BaseVersion, c, ev.At)
		if err != nil {
			return ids, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}
