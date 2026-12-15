package evidence

import "time"

// RelKind is the type of a typed, directed edge between two evidence records.
// Edges are how the campaign graph (CP2) walks from an event to the actor it
// implicates, from one session to the next, from a hypothesis to its support.
type RelKind string

const (
	RelDerivedFrom RelKind = "derived_from" // fact/hypothesis ← security event
	RelSupports    RelKind = "supports"     // evidence → hypothesis (raises confidence)
	RelContradicts RelKind = "contradicts"  // evidence → hypothesis (lowers confidence)
	RelSameSource  RelKind = "same_source"  // two events share a transport source key (Fact)
	RelSameActor   RelKind = "same_actor"   // inferred identity link (Hypothesis — never a Fact)
	RelPrecedes    RelKind = "precedes"     // temporal ordering within a session/campaign
	RelPartOf      RelKind = "part_of"      // event/session → campaign
	RelTargets     RelKind = "targets"      // event → asset/decoy

	// Temporal evidence-graph relationship vocabulary (H2-GRAPH-01). These edge
	// kinds let the graph express the full entity set {identity, session,
	// resource, service, workload, observation, finding, hypothesis, action,
	// incident} without forking a second edge type. Each is still an
	// evidence.Relationship: provenance-carrying, confidence-bearing, directed.
	RelObservedAccess  RelKind = "observed_access"      // session/identity → resource: an access we literally observed (Fact-grade)
	RelSharedResource  RelKind = "shared_resource"      // entity ↔ entity linked by a common resource — inference, NOT common ownership
	RelTemporalAssoc   RelKind = "temporal_association" // co-occurrence in a time window — inference, NEVER causation
	RelOwnership       RelKind = "ownership"            // identity → resource/service, from authoritative config (not inferred from behaviour)
	RelAuthentication  RelKind = "authentication"       // session → identity established by an authentication event
	RelEvidenceDep     RelKind = "evidence_dependency"  // finding/hypothesis → the observation(s) it rests on (the fusion DAG edge)
	RelPolicyViolation RelKind = "policy_violation"     // observation/action → the invariant/policy it violates
	RelActionAssoc     RelKind = "action_association"   // action → the finding/incident it responds to
)

// Relationship is a typed, directed, timestamped edge with its own provenance
// and confidence. Edges that encode inference (RelSameActor) carry < 1.0
// confidence; edges that restate observation (RelSameSource) carry 1.0.
type Relationship struct {
	Schema     int        `json:"schema"`
	ID         ID         `json:"id"`
	Kind       RelKind    `json:"kind"`
	From       ID         `json:"from"`
	To         ID         `json:"to"`
	Confidence Confidence `json:"confidence"`
	CreatedAt  time.Time  `json:"created_at"`
	Note       string     `json:"note,omitempty"`
	// Provenance records which sensor/derivation produced this edge and when.
	// An edge is a piece of evidence, not a fact: a link asserted with no
	// provenance cannot be audited back to a source, so the temporal evidence
	// graph (H2-GRAPH-02) rejects it. It stays optional on the bare type for
	// backward compatibility with the campaign graph's intra-session edges; the
	// graph layer is where presence is enforced.
	Provenance Provenance `json:"provenance,omitempty"`
}

// NewRelationship builds a typed edge. Inference edges should pass a confidence
// below 1.0; observational edges pass 1.0.
func NewRelationship(kind RelKind, from, to ID, conf Confidence) Relationship {
	return Relationship{
		Schema:     SchemaVersion,
		ID:         NewID("rel"),
		Kind:       kind,
		From:       from,
		To:         to,
		Confidence: conf.Clamp(),
		CreatedAt:  time.Now().UTC(),
	}
}

// NewProvenancedRelationship builds a typed edge that carries provenance. This
// is the constructor the temporal evidence graph uses: every edge it accepts
// must name the sensor/derivation it came from so the link is auditable.
func NewProvenancedRelationship(kind RelKind, from, to ID, conf Confidence, prov Provenance) Relationship {
	r := NewRelationship(kind, from, to, conf)
	if prov.RecordedAt.IsZero() {
		prov.RecordedAt = r.CreatedAt
	}
	r.Provenance = prov
	return r
}

// HasProvenance reports whether the edge carries the minimum auditability (a
// sensor name and a non-zero observation time). The evidence graph rejects an
// edge for which this is false.
func (r Relationship) HasProvenance() bool { return r.Provenance.Valid() }

// IsInference reports whether this edge encodes a probabilistic claim (as
// opposed to a direct restatement of observation).
func (r Relationship) IsInference() bool {
	switch r.Kind {
	case RelSameActor, RelSupports, RelContradicts, RelTargets,
		RelSharedResource, RelTemporalAssoc:
		// shared_resource and temporal_association are *correlations*: a shared
		// resource is not common ownership, and co-occurrence in time is not
		// causation. Both must read below 1.0 and be flagged as inference so an
		// explanation never presents them as proven links.
		return true
	default:
		// observed_access, authentication, evidence_dependency, policy_violation
		// and ownership restate a recorded observation or an authoritative
		// configuration link — not a probabilistic guess.
		return false
	}
}
