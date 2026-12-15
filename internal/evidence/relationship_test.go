package evidence

import "testing"

// The temporal evidence-graph edge vocabulary (H2-GRAPH-01) must classify
// correlation edges as inference and observational edges as not-inference, so
// an explanation never presents a shared resource or a temporal co-occurrence
// as a proven link (invariant 5: similarity ≠ common ownership, temporal
// proximity ≠ causation).
func TestRelKindInferenceClassification(t *testing.T) {
	inference := []RelKind{RelSharedResource, RelTemporalAssoc}
	observational := []RelKind{RelObservedAccess, RelAuthentication, RelEvidenceDep, RelPolicyViolation, RelOwnership}

	for _, k := range inference {
		r := NewRelationship(k, "a", "b", 0.6)
		if !r.IsInference() {
			t.Errorf("relationship kind %q should be inference", k)
		}
	}
	for _, k := range observational {
		r := NewRelationship(k, "a", "b", 1.0)
		if r.IsInference() {
			t.Errorf("relationship kind %q should not be inference", k)
		}
	}
}

// Every new edge kind is a valid evidence.Relationship: directed, typed,
// confidence-bounded.
func TestNewRelKindsValidate(t *testing.T) {
	for _, k := range []RelKind{
		RelObservedAccess, RelSharedResource, RelTemporalAssoc, RelOwnership,
		RelAuthentication, RelEvidenceDep, RelPolicyViolation, RelActionAssoc,
	} {
		r := NewRelationship(k, "from", "to", 0.9)
		if err := r.Validate(); err != nil {
			t.Errorf("kind %q: unexpected validation error: %v", k, err)
		}
	}
}
