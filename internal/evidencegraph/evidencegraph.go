// Package evidencegraph is Heramba's temporal evidence graph (brief §10,
// H2-GRAPH): a single, provenance-honest graph over the full intelligence-plane
// entity set, where every edge is a piece of evidence rather than an asserted
// fact.
//
// It does not fork a rival graph. The adjacency engine is the existing
// internal/campaign.Graph (typed nodes + evidence.Relationship edges); this
// package wraps it with (1) the richer entity vocabulary the brief names, (2)
// structural enforcement that every edge carries provenance, (3) an
// evidence-dependency DAG so fusion never double-counts, (4) retraction that
// propagates to dependent hypotheses, (5) a query/explainability trace, and (6)
// a wired asset/attack-path layer (internal/assetgraph) that preserves the
// defender-real-graph-never-serialises guarantee.
//
// Three invariants are load-bearing and encoded, not merely documented:
//
//   - An edge is evidence, not fact: an edge with no provenance is rejected.
//   - similarity ≠ common ownership: a shared_resource edge never upgrades to
//     ownership on its own (see guards.go).
//   - temporal proximity ≠ causation: a temporal_association edge is inference,
//     never a causal claim (see guards.go).
//
// The graph is safe for concurrent use.
package evidencegraph

import (
	"errors"
	"sync"
	"time"

	"github.com/Armur-Ai/heramba/internal/assetgraph"
	"github.com/Armur-Ai/heramba/internal/campaign"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

// Entity kinds covering the temporal evidence graph's node set (H2-GRAPH-01).
// They are campaign.NodeKind values so the embedded campaign.Graph stores them
// directly; KindSession and KindObservation reconcile with the campaign graph's
// own session/event nodes rather than duplicating them.
const (
	KindIdentity    = campaign.NodeKind("identity")
	KindSession     = campaign.NodeSession
	KindResource    = campaign.NodeKind("resource")
	KindService     = campaign.NodeKind("service")
	KindWorkload    = campaign.NodeKind("workload")
	KindObservation = campaign.NodeKind("observation")
	KindFinding     = campaign.NodeKind("finding")
	KindHypothesis  = campaign.NodeKind("hypothesis")
	KindAction      = campaign.NodeKind("action")
	KindIncident    = campaign.NodeKind("incident")
)

var (
	// ErrNoProvenance is returned when an edge is offered with no auditable
	// source. An edge is evidence, not fact (H2-GRAPH-02).
	ErrNoProvenance = errors.New("evidencegraph: edge rejected — no provenance (an edge is evidence, not fact)")
	// ErrUnknownEndpoint is returned when an edge names a node the graph does
	// not hold. Edges connect known entities; dangling edges are not evidence.
	ErrUnknownEndpoint = errors.New("evidencegraph: edge references an unknown node")
)

// Graph is the temporal evidence graph. It serialises all access to the
// embedded campaign.Graph (which is not itself concurrency-safe) behind a
// single lock, so concurrent updates are race-free.
type Graph struct {
	mu sync.RWMutex
	g  *campaign.Graph

	// bounded-growth bookkeeping (H2-GRAPH-03)
	bounds  Bounds
	present map[evidence.ID]struct{}
	order   []evidence.ID

	// retraction bookkeeping (H2-GRAPH-05): hypotheses the graph can demote,
	// and the set of observations that have been retracted.
	hyps      map[evidence.ID]*evidence.Hypothesis
	retracted map[evidence.ID]bool

	// asset/attack-path layer (H2-GRAPH-08): the wired assetgraph and the
	// mapping from evidence resource nodes to its nodes. Defender-only; it is
	// exposed outward only through assetgraph's fail-closed serializer.
	assets     *assetgraph.Graph
	assetLinks map[evidence.ID]string
}

// New returns an empty, unbounded temporal evidence graph.
func New() *Graph {
	return &Graph{
		g:         campaign.NewGraph(),
		present:   map[evidence.ID]struct{}{},
		hyps:      map[evidence.ID]*evidence.Hypothesis{},
		retracted: map[evidence.ID]bool{},
	}
}

// AddEntity inserts or replaces a node of the given entity kind. t is the node's
// position on the timeline (observation time for observations, creation time for
// findings/hypotheses/actions/incidents).
func (eg *Graph) AddEntity(id evidence.ID, kind campaign.NodeKind, label string, t time.Time) {
	eg.mu.Lock()
	defer eg.mu.Unlock()
	eg.g.AddNode(campaign.Node{ID: id, Kind: kind, Label: label, Time: t.UTC()})
	eg.trackLocked(id)
	eg.compactLocked()
}

// AddObservation is a convenience for the common case: record a SecurityEvent
// as an observation node, timed at its observation moment.
func (eg *Graph) AddObservation(e evidence.SecurityEvent, label string) {
	eg.AddEntity(e.ID, KindObservation, label, e.Provenance.ObservedAt)
}

// AddEdge inserts a typed, provenanced edge. It rejects an edge that carries no
// provenance (ErrNoProvenance) and an edge whose endpoints are not both present
// (ErrUnknownEndpoint). This is the structural enforcement point for
// H2-GRAPH-02: every relationship the graph holds is auditable evidence.
func (eg *Graph) AddEdge(r evidence.Relationship) error {
	if !r.HasProvenance() {
		return ErrNoProvenance
	}
	eg.mu.Lock()
	defer eg.mu.Unlock()
	if _, ok := eg.g.Node(r.From); !ok {
		return ErrUnknownEndpoint
	}
	if _, ok := eg.g.Node(r.To); !ok {
		return ErrUnknownEndpoint
	}
	return eg.g.AddEdge(r)
}

// Node returns a node by ID.
func (eg *Graph) Node(id evidence.ID) (campaign.Node, bool) {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	return eg.g.Node(id)
}

// Out returns edges leaving a node (copied, safe to read without the lock).
func (eg *Graph) Out(id evidence.ID) []evidence.Relationship {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	return append([]evidence.Relationship(nil), eg.g.Out(id)...)
}

// In returns edges entering a node (copied).
func (eg *Graph) In(id evidence.ID) []evidence.Relationship {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	return append([]evidence.Relationship(nil), eg.g.In(id)...)
}

// NodesByKind returns all nodes of a kind, time-sorted.
func (eg *Graph) NodesByKind(k campaign.NodeKind) []campaign.Node {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	return eg.g.NodesByKind(k)
}

// NodeCount / EdgeCount report graph size.
func (eg *Graph) NodeCount() int {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	return eg.g.NodeCount()
}

func (eg *Graph) EdgeCount() int {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	return eg.g.EdgeCount()
}
