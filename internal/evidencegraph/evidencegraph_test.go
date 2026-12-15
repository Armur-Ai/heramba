package evidencegraph

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

func prov() evidence.Provenance {
	return evidence.Provenance{Sensor: "edge", ObservedAt: time.Now().UTC()}
}

func TestAddEntityAndEdge(t *testing.T) {
	eg := New()
	now := time.Now().UTC()
	eg.AddEntity("id1", KindIdentity, "svc-account/billing", now)
	eg.AddEntity("res1", KindResource, "/v1/invoices", now)

	if eg.NodeCount() != 2 {
		t.Fatalf("NodeCount=%d, want 2", eg.NodeCount())
	}
	r := evidence.NewProvenancedRelationship(evidence.RelObservedAccess, "id1", "res1", 1.0, prov())
	if err := eg.AddEdge(r); err != nil {
		t.Fatalf("AddEdge: %v", err)
	}
	if eg.EdgeCount() != 1 {
		t.Fatalf("EdgeCount=%d, want 1", eg.EdgeCount())
	}
	if got := eg.Out("id1"); len(got) != 1 || got[0].Kind != evidence.RelObservedAccess {
		t.Fatalf("Out(id1) = %+v", got)
	}
}

// H2-GRAPH-02 acceptance: an edge with no provenance is rejected.
func TestEdgeWithoutProvenanceRejected(t *testing.T) {
	eg := New()
	now := time.Now().UTC()
	eg.AddEntity("a", KindIdentity, "a", now)
	eg.AddEntity("b", KindResource, "b", now)

	bare := evidence.NewRelationship(evidence.RelObservedAccess, "a", "b", 1.0)
	if err := eg.AddEdge(bare); err != ErrNoProvenance {
		t.Fatalf("expected ErrNoProvenance, got %v", err)
	}
	if eg.EdgeCount() != 0 {
		t.Fatalf("rejected edge must not be stored, EdgeCount=%d", eg.EdgeCount())
	}
}

func TestEdgeUnknownEndpointRejected(t *testing.T) {
	eg := New()
	eg.AddEntity("a", KindIdentity, "a", time.Now())
	r := evidence.NewProvenancedRelationship(evidence.RelObservedAccess, "a", "ghost", 1.0, prov())
	if err := eg.AddEdge(r); err != ErrUnknownEndpoint {
		t.Fatalf("expected ErrUnknownEndpoint, got %v", err)
	}
}
