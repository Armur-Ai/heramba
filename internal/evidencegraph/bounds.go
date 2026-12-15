package evidencegraph

import (
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// Bounds caps the graph's growth so a sustained event stream reaches a bounded
// steady state rather than growing without limit (H2-GRAPH-03). Updates stay
// incremental — nodes are added and evicted one at a time, never rebuilt.
//
// A zero value is unbounded (the default). MaxNodes evicts the
// least-recently-inserted nodes once the cap is exceeded; TTL lets a periodic
// Sweep drop nodes older than the retention window.
type Bounds struct {
	MaxNodes int           // 0 = no node cap
	TTL      time.Duration // 0 = no time-based expiry
}

// SetBounds installs growth bounds and immediately compacts to satisfy MaxNodes.
func (eg *Graph) SetBounds(b Bounds) {
	eg.mu.Lock()
	defer eg.mu.Unlock()
	eg.bounds = b
	eg.compactLocked()
}

// trackLocked records a node's first-insert order. For a stream of fresh IDs
// this gives FIFO eviction; re-inserting an existing ID keeps its original
// place (it refreshes content, not recency) — the honest behaviour for an
// append-mostly evidence stream.
func (eg *Graph) trackLocked(id evidence.ID) {
	if _, seen := eg.present[id]; seen {
		return
	}
	eg.present[id] = struct{}{}
	eg.order = append(eg.order, id)
}

// compactLocked evicts least-recently-inserted nodes until the node count is
// within MaxNodes, skipping order entries whose node is already gone.
func (eg *Graph) compactLocked() {
	if eg.bounds.MaxNodes <= 0 {
		return
	}
	i := 0
	for eg.g.NodeCount() > eg.bounds.MaxNodes && i < len(eg.order) {
		id := eg.order[i]
		i++
		if _, ok := eg.present[id]; !ok {
			continue
		}
		eg.dropLocked(id)
	}
	if i > 0 { // drop the consumed prefix so order cannot grow unbounded either
		eg.order = append(eg.order[:0], eg.order[i:]...)
	}
}

// Sweep removes every node whose timeline position is at or before cutoff and
// returns how many were removed. It is the time-based expiry sweep; callers run
// it periodically with cutoff = now-TTL. Bounded cost: one pass over live nodes.
func (eg *Graph) Sweep(cutoff time.Time) int {
	eg.mu.Lock()
	defer eg.mu.Unlock()
	var stale []evidence.ID
	for id := range eg.present {
		n, ok := eg.g.Node(id)
		if !ok {
			delete(eg.present, id)
			continue
		}
		if !n.Time.After(cutoff) {
			stale = append(stale, id)
		}
	}
	for _, id := range stale {
		eg.dropLocked(id)
	}
	return len(stale)
}

// dropLocked removes a node and forgets all bookkeeping associated with it.
func (eg *Graph) dropLocked(id evidence.ID) {
	eg.g.RemoveNode(id)
	delete(eg.present, id)
	delete(eg.hyps, id)
	delete(eg.retracted, id)
}
