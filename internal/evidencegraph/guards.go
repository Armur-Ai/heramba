package evidencegraph

import (
	"errors"
	"fmt"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// Two invariants from the mandate are enforced here structurally, not by
// convention (brief §10, invariant 5):
//
//   - temporal proximity ≠ causation: a temporal-association edge is always
//     inference and can never reach certainty.
//   - similarity ≠ common ownership: entities that merely share a resource are
//     never recorded as co-owned; ownership requires an authoritative source.

const maxInferenceConfidence evidence.Confidence = 0.95

// Reserved provenance sensor names for correlation-derived edges. An ownership
// edge may NOT claim one of these as its source — ownership is authoritative,
// not inferred from behaviour.
const (
	sensorTemporal = "evidencegraph/temporal-association"
	sensorShared   = "evidencegraph/shared-resource"
)

var (
	// ErrCausationClaim rejects an attempt to assert a correlation edge as a
	// certainty (which would imply causation).
	ErrCausationClaim = errors.New("evidencegraph: temporal proximity is not causation — a temporal_association edge cannot be certain")
	// ErrInferredOwnership rejects an ownership edge whose provenance is a
	// correlation sensor: similarity is not common ownership.
	ErrInferredOwnership = errors.New("evidencegraph: similarity is not common ownership — ownership needs an authoritative source, not a correlation")
)

// AddTemporalAssociation records that two entities co-occurred within a time
// window. It is correlation, not cause: the edge is always inference, its
// confidence is capped below certainty, and the window is recorded for audit.
func (eg *Graph) AddTemporalAssociation(a, b evidence.ID, window time.Duration, conf evidence.Confidence, prov evidence.Provenance) error {
	if conf >= 1.0 {
		return ErrCausationClaim
	}
	if conf > maxInferenceConfidence {
		conf = maxInferenceConfidence
	}
	if prov.Sensor == "" {
		prov.Sensor = sensorTemporal
	}
	r := evidence.NewProvenancedRelationship(evidence.RelTemporalAssoc, a, b, conf, prov)
	r.Note = fmt.Sprintf("co-occurrence within %s — temporal proximity, NOT causation", window)
	return eg.AddEdge(r)
}

// AddSharedResource records that two entities both touched a common resource. It
// is correlation, not co-ownership: the edge is inference, confidence is capped,
// and it never establishes an ownership relation (see HasOwnership).
func (eg *Graph) AddSharedResource(a, b evidence.ID, conf evidence.Confidence, prov evidence.Provenance) error {
	if conf > maxInferenceConfidence {
		conf = maxInferenceConfidence
	}
	if prov.Sensor == "" {
		prov.Sensor = sensorShared
	}
	r := evidence.NewProvenancedRelationship(evidence.RelSharedResource, a, b, conf, prov)
	r.Note = "shared resource — similarity, NOT common ownership"
	return eg.AddEdge(r)
}

// AddOwnership records an authoritative ownership link (identity owns a
// resource/service), from configuration rather than inference. It rejects any
// edge whose provenance is a correlation sensor: ownership is never concluded
// from similarity or temporal proximity.
func (eg *Graph) AddOwnership(owner, owned evidence.ID, prov evidence.Provenance) error {
	switch prov.Sensor {
	case "", sensorTemporal, sensorShared:
		return ErrInferredOwnership
	}
	r := evidence.NewProvenancedRelationship(evidence.RelOwnership, owner, owned, 1.0, prov)
	return eg.AddEdge(r)
}

// HasOwnership reports whether an authoritative ownership edge links a to b.
// Correlation edges (shared_resource, temporal_association) never count — this
// is the query-side half of the similarity ≠ common ownership guard.
func (eg *Graph) HasOwnership(a, b evidence.ID) bool {
	for _, e := range eg.Out(a) {
		if e.Kind == evidence.RelOwnership && e.To == b {
			return true
		}
	}
	return false
}
