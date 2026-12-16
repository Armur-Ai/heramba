package evidence

import (
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
)

// Stage is an attack-stage label (loosely kill-chain / ATT&CK-aligned). It is a
// *hypothesis dimension*, never asserted as fact from a single event.
type Stage string

const (
	StageUnknown        Stage = "unknown"
	StageRecon          Stage = "recon"           // surface enumeration, fingerprinting
	StageAccess         Stage = "access"          // auth probing, credential use
	StageDiscovery      Stage = "discovery"       // post-access mapping
	StageExfiltration   Stage = "exfiltration"    // data egress / OOB callback
	StageImpact         Stage = "impact"          // destructive / objective completion
	StageDeceptionTouch Stage = "deception_touch" // touched a decoy / canary (zero-FP)
)

// SecurityEvent is the ONE canonical, versioned currency of the intelligence
// plane (H1-EVT-01). It wraps the raw detail of a data-plane detection with the
// metadata correlation needs: a stable ID, provenance, a source *key* (not an
// identity), an optional target, a confidence, a tentative stage, and the
// canonical reference/category/classification fields.
//
// The flat data-plane event.Event is the edge-local *projection* of this type:
// FromDetection lifts a projection into the canonical event, and the mapping is
// documented in docs/architecture/event-model.md. Every field added beyond the
// original core is optional (omitempty) so existing producers stay valid while
// richer sensors populate the full model.
//
// Where the roadmap's field set is already covered by existing structure it is
// NOT duplicated: sensor_id, observed_at, and ingested_at live in Provenance
// (Sensor / ObservedAt / RecordedAt); evidence_ref is EvidenceRef.
type SecurityEvent struct {
	Schema     int               `json:"schema"`
	ID         ID                `json:"id"`
	Kind       event.Kind        `json:"kind"`
	Severity   event.Severity    `json:"severity"`
	Stage      Stage             `json:"stage"`
	SourceKey  string            `json:"source_key"`       // transport key (IP, etc.) — NOT an identity
	Target     string            `json:"target,omitempty"` // decoy path, token, endpoint
	Confidence Confidence        `json:"confidence"`       // 1.0 for deception hits
	Detail     string            `json:"detail,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"` // normalized labels (method, ua, path…)
	Provenance Provenance        `json:"provenance"`

	// Canonical convergence fields (H1-EVT-01). All optional.
	Tenant             string         `json:"tenant,omitempty"`              // tenant scope (customer sovereignty)
	SourceType         string         `json:"source_type,omitempty"`         // producing source class: "http_edge", "auth", "network"…
	Refs               Refs           `json:"refs,omitempty"`                // entity/session/identity/resource/service/environment keys
	EventCategory      EventCategory  `json:"event_category,omitempty"`      // domain of the observation
	ActionCategory     ActionCategory `json:"action_category,omitempty"`     // normalized action
	Outcome            Outcome        `json:"outcome,omitempty"`             // success/failure/denied/unknown
	EvidenceRef        ID             `json:"evidence_ref,omitempty"`        // pointer to a stored raw/supporting record
	DataClassification DataClass      `json:"data_classification,omitempty"` // sensitivity of carried data
	CorrelationID      string         `json:"correlation_id,omitempty"`      // one incident traced across planes
	PolicyVersion      string         `json:"policy_version,omitempty"`      // policy in force when observed
}

// NewSecurityEvent builds a normalized event with a fresh ID and the current
// schema version. ObservedAt/RecordedAt default to now when the caller leaves
// provenance times zero.
func NewSecurityEvent(kind event.Kind, sev event.Severity, sourceKey string, prov Provenance) SecurityEvent {
	now := time.Now().UTC()
	if prov.ObservedAt.IsZero() {
		prov.ObservedAt = now
	}
	if prov.RecordedAt.IsZero() {
		prov.RecordedAt = now
	}
	return SecurityEvent{
		Schema:     SchemaVersion,
		ID:         NewID("se"),
		Kind:       kind,
		Severity:   sev,
		Stage:      StageUnknown,
		SourceKey:  sourceKey,
		Confidence: 0,
		Attributes: map[string]string{},
		Provenance: prov,
	}
}

// WithAttr sets a normalized attribute and returns the event (chainable).
func (e SecurityEvent) WithAttr(k, v string) SecurityEvent {
	if e.Attributes == nil {
		e.Attributes = map[string]string{}
	}
	e.Attributes[k] = v
	return e
}

// WithStage sets the tentative attack stage and returns the event.
func (e SecurityEvent) WithStage(s Stage) SecurityEvent {
	e.Stage = s
	return e
}

// --- Canonical-field builders (H1-EVT-01). All chainable, all optional. ---

// WithTenant scopes the event to a tenant.
func (e SecurityEvent) WithTenant(t string) SecurityEvent { e.Tenant = t; return e }

// WithSourceType sets the producing source class.
func (e SecurityEvent) WithSourceType(s string) SecurityEvent { e.SourceType = s; return e }

// WithRefs sets the typed entity references.
func (e SecurityEvent) WithRefs(r Refs) SecurityEvent { e.Refs = r; return e }

// WithCategory sets the event and action categories.
func (e SecurityEvent) WithCategory(ev EventCategory, act ActionCategory) SecurityEvent {
	e.EventCategory = ev
	e.ActionCategory = act
	return e
}

// WithOutcome sets the observed outcome.
func (e SecurityEvent) WithOutcome(o Outcome) SecurityEvent { e.Outcome = o; return e }

// WithEvidenceRef points the event at a stored supporting record.
func (e SecurityEvent) WithEvidenceRef(id ID) SecurityEvent { e.EvidenceRef = id; return e }

// WithDataClass sets the data sensitivity classification.
func (e SecurityEvent) WithDataClass(c DataClass) SecurityEvent { e.DataClassification = c; return e }

// WithCorrelationID tags the event with an incident correlation ID so one
// incident is traceable edge→intel→decision→enforcement→verify (H1-EVT-09 seam).
func (e SecurityEvent) WithCorrelationID(id string) SecurityEvent { e.CorrelationID = id; return e }

// WithPolicyVersion records the policy in force when the event was observed.
func (e SecurityEvent) WithPolicyVersion(v string) SecurityEvent { e.PolicyVersion = v; return e }

// --- Canonical accessors mapping to Provenance (no duplicated storage). ---

// SensorID returns the producing sensor (canonical sensor_id == Provenance.Sensor).
func (e SecurityEvent) SensorID() string { return e.Provenance.Sensor }

// ObservedAt returns when the event happened in the world.
func (e SecurityEvent) ObservedAt() time.Time { return e.Provenance.ObservedAt }

// IngestedAt returns when Heramba ingested it (canonical ingested_at).
func (e SecurityEvent) IngestedAt() time.Time { return e.Provenance.RecordedAt }

// FromDetection lifts a flat data-plane event.Event into a normalized
// SecurityEvent, carrying its confidence and labels and attaching provenance.
// The sensor name identifies which collector observed it.
func FromDetection(d event.Event, sensor, rawRef string) SecurityEvent {
	prov := Provenance{
		Sensor:     sensor,
		RawRef:     rawRef,
		ObservedAt: d.Time,
		RecordedAt: time.Now().UTC(),
	}
	if prov.ObservedAt.IsZero() {
		prov.ObservedAt = prov.RecordedAt
	}
	se := SecurityEvent{
		Schema:     SchemaVersion,
		ID:         NewID("se"),
		Kind:       d.Kind,
		Severity:   d.Severity,
		Stage:      stageForKind(d.Kind),
		SourceKey:  d.Source,
		Target:     d.Target,
		Confidence: Confidence(d.Confidence).Clamp(),
		Detail:     d.Detail,
		Attributes: map[string]string{},
		Provenance: prov,
	}
	for k, v := range d.Labels {
		se.Attributes[k] = v
	}
	return se
}

// stageForKind maps a detection kind to its most likely attack stage. This is a
// default hint only; campaign correlation may revise it with more context.
func stageForKind(k event.Kind) Stage {
	switch k {
	case event.KindDecoyHit, event.KindCanaryTriggered, event.KindCounterDeployed:
		return StageDeceptionTouch
	case event.KindAgenticTraffic, event.KindProbe, event.KindRateLimited:
		return StageRecon
	case event.KindEgressBlocked:
		return StageExfiltration
	default:
		return StageUnknown
	}
}
