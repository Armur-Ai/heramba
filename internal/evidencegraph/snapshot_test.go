package evidencegraph

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/assetgraph"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

// buildSyntheticGraph assembles a small, realistic evidence graph: two
// observations, a hypothesis that depends on them, a resource, and an observed
// access edge. It returns the graph plus the IDs used.
func buildSyntheticGraph(t *testing.T) *Graph {
	t.Helper()
	eg := New()
	t0 := time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)

	eg.AddEntity("obs1", KindObservation, "decoy hit /.env", t0)
	eg.AddEntity("obs2", KindObservation, "decoy hit /admin", t0.Add(time.Second))
	eg.AddEntity("res1", KindResource, "/v1/invoices", t0.Add(2*time.Second))
	eg.AddEntity("hyp1", KindHypothesis, "source is enumerating", t0.Add(3*time.Second))

	if err := eg.AddEdge(evidence.NewProvenancedRelationship(
		evidence.RelObservedAccess, "obs1", "res1", 1.0, prov())); err != nil {
		t.Fatalf("add observed_access: %v", err)
	}
	if err := eg.AddDependency("hyp1", "obs1", 0.6, prov()); err != nil {
		t.Fatalf("add dependency hyp1->obs1: %v", err)
	}
	if err := eg.AddDependency("hyp1", "obs2", 0.6, prov()); err != nil {
		t.Fatalf("add dependency hyp1->obs2: %v", err)
	}
	return eg
}

func TestSnapshotRoundTrip(t *testing.T) {
	eg := buildSyntheticGraph(t)
	// Mark one observation retracted so the snapshot must carry retraction state.
	eg.mu.Lock()
	eg.retracted["obs2"] = true
	eg.mu.Unlock()

	snap := eg.Snapshot()
	if len(snap.Nodes) != eg.NodeCount() {
		t.Fatalf("snapshot has %d nodes, graph has %d", len(snap.Nodes), eg.NodeCount())
	}
	if len(snap.Edges) != eg.EdgeCount() {
		t.Fatalf("snapshot has %d edges, graph has %d", len(snap.Edges), eg.EdgeCount())
	}

	restored, err := LoadSnapshot(snap)
	if err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}

	// Node/edge counts match.
	if restored.NodeCount() != eg.NodeCount() {
		t.Fatalf("restored NodeCount=%d, want %d", restored.NodeCount(), eg.NodeCount())
	}
	if restored.EdgeCount() != eg.EdgeCount() {
		t.Fatalf("restored EdgeCount=%d, want %d", restored.EdgeCount(), eg.EdgeCount())
	}

	// Every original node survives with the same kind/label/time.
	for _, n := range snap.Nodes {
		got, ok := restored.Node(n.ID)
		if !ok {
			t.Fatalf("restored graph missing node %s", n.ID)
		}
		if got.Kind != n.Kind || got.Label != n.Label || !got.Time.Equal(n.Time) {
			t.Fatalf("node %s mismatch: got %+v want %+v", n.ID, got, n)
		}
	}

	// The dependency DAG survives: hyp1 still roots on obs1 and obs2.
	roots := restored.RootObservations("hyp1")
	if len(roots) != 2 {
		t.Fatalf("restored RootObservations(hyp1)=%v, want obs1+obs2", roots)
	}

	// Retraction markers survive the round-trip.
	restored.mu.RLock()
	gotRetracted := restored.retracted["obs2"]
	restored.mu.RUnlock()
	if !gotRetracted {
		t.Fatal("restored graph lost the obs2 retraction marker")
	}
}

// A second snapshot of the restored graph must equal the first — serialisation
// is stable and order-independent.
func TestSnapshotDeterministic(t *testing.T) {
	eg := buildSyntheticGraph(t)
	a := eg.Snapshot()
	restored, err := LoadSnapshot(a)
	if err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}
	b := restored.Snapshot()
	if len(a.Nodes) != len(b.Nodes) || len(a.Edges) != len(b.Edges) {
		t.Fatalf("snapshot not stable: a=(%d,%d) b=(%d,%d)", len(a.Nodes), len(a.Edges), len(b.Nodes), len(b.Edges))
	}
	for i := range a.Nodes {
		if a.Nodes[i].ID != b.Nodes[i].ID {
			t.Fatalf("node order differs at %d: %s vs %s", i, a.Nodes[i].ID, b.Nodes[i].ID)
		}
	}
}

// WriteSnapshot on a graph with no asset layer (or a synthetic one) succeeds.
func TestWriteSnapshotSyntheticSucceeds(t *testing.T) {
	eg := buildSyntheticGraph(t)

	// No asset layer: exportable.
	var buf bytes.Buffer
	if err := eg.WriteSnapshot(&buf); err != nil {
		t.Fatalf("WriteSnapshot (no asset layer): %v", err)
	}
	if !strings.Contains(buf.String(), "obs1") {
		t.Fatalf("export missing node content: %s", buf.String())
	}

	// Synthetic asset layer: still exportable, and its adversary view is embedded.
	ag := assetgraph.New(assetgraph.RealmSynthetic)
	ag.AddNode(assetgraph.Node{ID: "svc-a", Kind: assetgraph.KindAsset, Label: "billing-decoy"})
	eg.AttachAssetGraph(ag)
	eg.LinkResourceToAsset("res1", "svc-a")

	buf.Reset()
	if err := eg.WriteSnapshot(&buf); err != nil {
		t.Fatalf("WriteSnapshot (synthetic asset layer): %v", err)
	}
	if !strings.Contains(buf.String(), "asset_view") || !strings.Contains(buf.String(), "svc-a") {
		t.Fatalf("synthetic asset view not embedded: %s", buf.String())
	}
}

// H2-GRAPH-07 acceptance: exporting a graph whose asset layer is a REAL graph
// fails closed with ErrRealGraphExposure and writes nothing.
func TestWriteSnapshotRealFailsClosed(t *testing.T) {
	eg := buildSyntheticGraph(t)

	real := assetgraph.New(assetgraph.RealmReal)
	real.AddNode(assetgraph.Node{ID: "prod-db", Kind: assetgraph.KindAsset, Label: "customer-db", CrownJewel: true})
	eg.AttachAssetGraph(real)

	var buf bytes.Buffer
	err := eg.WriteSnapshot(&buf)
	if !errors.Is(err, ErrRealGraphExposure) {
		t.Fatalf("expected ErrRealGraphExposure, got %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("a refused export must leak nothing; wrote %d bytes: %q", buf.Len(), buf.String())
	}
	// The real node's label must never appear in any output.
	if strings.Contains(buf.String(), "customer-db") || strings.Contains(buf.String(), "prod-db") {
		t.Fatal("real asset leaked into export")
	}
}
