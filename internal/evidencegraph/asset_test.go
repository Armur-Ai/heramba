package evidencegraph

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/assetgraph"
)

// H2-GRAPH-08 acceptance: exporting the graph never leaks a Real-realm node.
// With a Real asset layer attached, the adversary-facing export fails closed
// with ErrRealGraphExposure and emits nothing containing the real node id.
func TestExportNeverLeaksRealNode(t *testing.T) {
	eg := New()
	real := assetgraph.New(assetgraph.RealmReal)
	real.AddNode(assetgraph.Node{ID: "real-prod-db", Kind: assetgraph.KindAsset, Label: "prod customer DB", CrownJewel: true, Risk: 0.9})
	eg.AttachAssetGraph(real)

	var buf bytes.Buffer
	err := eg.ExportAdversaryView(&buf)
	if !errors.Is(err, assetgraph.ErrRealGraphExposure) {
		t.Fatalf("expected ErrRealGraphExposure, got %v", err)
	}
	if strings.Contains(buf.String(), "real-prod-db") {
		t.Fatalf("real node id leaked into adversary export: %q", buf.String())
	}
}

// A synthetic asset layer exports cleanly and is reachable from observed
// activity via the wired attack-path query.
func TestSyntheticAssetLayerExportsAndPaths(t *testing.T) {
	eg := New()
	syn := assetgraph.New(assetgraph.RealmSynthetic)
	syn.AddNode(assetgraph.Node{ID: "lure-api", Kind: assetgraph.KindAPI, Label: "fake admin API"})
	syn.AddNode(assetgraph.Node{ID: "lure-db", Kind: assetgraph.KindAsset, Label: "fake secrets store", CrownJewel: true, Risk: 0.8})
	if err := syn.AddEdge(assetgraph.Edge{From: "lure-api", To: "lure-db", Kind: assetgraph.EdgeReaches, Weight: 0.9}); err != nil {
		t.Fatalf("AddEdge: %v", err)
	}
	eg.AttachAssetGraph(syn)

	// Observe access to a resource and link it into the asset layer.
	eg.AddEntity("res-1", KindResource, "/admin", time.Now())
	eg.LinkResourceToAsset("res-1", "lure-api")

	path, ok := eg.AttackPathFromResource("res-1")
	if !ok || len(path.Nodes) == 0 {
		t.Fatalf("expected an attack path from the linked resource, got ok=%v path=%+v", ok, path)
	}
	if path.Nodes[len(path.Nodes)-1] != "lure-db" {
		t.Fatalf("path should reach the crown jewel lure-db, got %v", path.Nodes)
	}

	var buf bytes.Buffer
	if err := eg.ExportAdversaryView(&buf); err != nil {
		t.Fatalf("synthetic export: %v", err)
	}
	if !strings.Contains(buf.String(), "lure-api") {
		t.Fatalf("synthetic export missing node: %q", buf.String())
	}
	// Defender-only valuation (risk/crown-jewel) must not appear in the view.
	if strings.Contains(buf.String(), "crown_jewel") || strings.Contains(buf.String(), "\"risk\"") {
		t.Fatalf("adversary view leaked defender valuation: %q", buf.String())
	}
}

// With no asset layer attached there is nothing an adversary may ever see.
func TestExportNoAssetLayer(t *testing.T) {
	eg := New()
	var buf bytes.Buffer
	if err := eg.ExportAdversaryView(&buf); err != nil {
		t.Fatalf("export with no asset layer: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected empty export, got %q", buf.String())
	}
}
