package campaign

import (
	"testing"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// RemoveNode drops a node and every edge incident to it, leaving the out/in
// adjacency of its neighbours consistent (H2-GRAPH-03: expiry/compaction).
func TestRemoveNode(t *testing.T) {
	g := NewGraph()
	g.AddNode(Node{ID: "a", Kind: NodeSession})
	g.AddNode(Node{ID: "b", Kind: NodeActor})
	g.AddNode(Node{ID: "c", Kind: NodeCampaign})
	mustEdge(t, g, evidence.RelSameActor, "a", "b")
	mustEdge(t, g, evidence.RelPartOf, "a", "c")
	mustEdge(t, g, evidence.RelPartOf, "b", "c")

	g.RemoveNode("c")

	if _, ok := g.Node("c"); ok {
		t.Fatal("node c should be gone")
	}
	// Edges a->c and b->c must be gone from a and b's out-adjacency.
	if len(g.Out("a")) != 1 || g.Out("a")[0].To != "b" {
		t.Fatalf("a.out not cleaned: %+v", g.Out("a"))
	}
	if len(g.Out("b")) != 0 {
		t.Fatalf("b.out not cleaned: %+v", g.Out("b"))
	}
	if g.EdgeCount() != 1 {
		t.Fatalf("EdgeCount=%d, want 1", g.EdgeCount())
	}
	// Removing an absent node is a no-op.
	g.RemoveNode("zzz")
}

func mustEdge(t *testing.T, g *Graph, k evidence.RelKind, from, to evidence.ID) {
	t.Helper()
	if err := g.AddEdge(evidence.NewRelationship(k, from, to, 1.0)); err != nil {
		t.Fatalf("AddEdge %s->%s: %v", from, to, err)
	}
}
