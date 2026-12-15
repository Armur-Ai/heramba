package evidencegraph

import (
	"sort"

	"github.com/Armur-Ai/heramba/internal/campaign"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

// Snapshot is a serialisable, point-in-time copy of the temporal evidence
// graph's topology (H2-GRAPH-07): every node, every provenanced edge, and the
// set of retracted observation IDs. It is deliberately the *evidence* plane
// only — the attached asset/attack-path layer (internal/assetgraph) is never
// folded into a Snapshot, so a defender-side checkpoint of the evidence graph
// can never carry a real asset topology outward. Adversary-facing export is a
// separate, fail-closed path (WriteSnapshot).
//
// A Snapshot round-trips: LoadSnapshot(g.Snapshot()) rebuilds a graph with the
// same nodes, edges, and retraction markers. What it does not restore is the
// live hypothesis-demotion registry (the in-memory *Hypothesis pointers a
// retraction would revise); those are re-established when hypotheses are
// re-registered, and the retraction markers themselves are preserved so the
// restored graph still knows which observations were invalidated.
type Snapshot struct {
	Schema    int                     `json:"schema"`
	Nodes     []campaign.Node         `json:"nodes"`
	Edges     []evidence.Relationship `json:"edges"`
	Retracted []evidence.ID           `json:"retracted,omitempty"`
}

// Snapshot captures the current graph topology. It is safe for concurrent use
// and returns a deep, independent copy: the caller may hold it while the graph
// continues to mutate.
func (eg *Graph) Snapshot() Snapshot {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	return eg.snapshotLocked()
}

// snapshotLocked builds the snapshot assuming the caller holds at least a read
// lock. Nodes are emitted in timeline order (then ID) so the output is
// deterministic regardless of map iteration order.
func (eg *Graph) snapshotLocked() Snapshot {
	snap := Snapshot{Schema: evidence.SchemaVersion}

	ids := make([]evidence.ID, 0, len(eg.present))
	for id := range eg.present {
		if _, ok := eg.g.Node(id); ok {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		ni, _ := eg.g.Node(ids[i])
		nj, _ := eg.g.Node(ids[j])
		if !ni.Time.Equal(nj.Time) {
			return ni.Time.Before(nj.Time)
		}
		return ids[i] < ids[j]
	})

	for _, id := range ids {
		n, _ := eg.g.Node(id)
		snap.Nodes = append(snap.Nodes, n)
		// Out() returns each edge once (keyed on its source), so iterating every
		// node's out-edges enumerates every edge exactly once.
		for _, e := range eg.g.Out(id) {
			snap.Edges = append(snap.Edges, e)
		}
	}

	for id, yes := range eg.retracted {
		if yes {
			snap.Retracted = append(snap.Retracted, id)
		}
	}
	sort.Slice(snap.Retracted, func(i, j int) bool { return snap.Retracted[i] < snap.Retracted[j] })
	return snap
}

// LoadSnapshot rebuilds a temporal evidence graph from a Snapshot. It restores
// nodes, edges, and retraction markers exactly, so the result is equal (by
// node/edge/retraction content) to the graph the Snapshot was taken from. It
// returns an error only if a restored edge is structurally invalid.
func LoadSnapshot(s Snapshot) (*Graph, error) {
	eg := New()
	for _, n := range s.Nodes {
		eg.g.AddNode(n)
		eg.trackLocked(n.ID)
	}
	for _, e := range s.Edges {
		// Restore via the underlying graph: these edges were already accepted
		// once (they carry provenance where the evidence layer required it), so
		// we replay them faithfully rather than re-gating them.
		if err := eg.g.AddEdge(e); err != nil {
			return nil, err
		}
	}
	for _, id := range s.Retracted {
		eg.retracted[id] = true
	}
	return eg, nil
}
