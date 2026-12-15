package evidencegraph

import (
	"errors"
	"sort"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// ErrDependencyCycle is returned when an evidence-dependency edge would create
// a cycle. Conclusions depend on evidence, never (even transitively) on
// themselves; the dependency structure must stay a DAG.
var ErrDependencyCycle = errors.New("evidencegraph: evidence-dependency edge would create a cycle")

// AddDependency records that a conclusion (a finding or hypothesis) rests on a
// piece of evidence (an observation, or a lower-level conclusion). It is the
// load-bearing evidence-dependency edge (H2-GRAPH-04): it lets fusion tell when
// two conclusions share a root observation and so must not be counted as
// independent confirmations.
//
// The edge is conclusion -> dependsOn. It is rejected if either endpoint is
// unknown, if it carries no provenance, or if it would make the dependency
// structure cyclic (ErrDependencyCycle).
func (eg *Graph) AddDependency(conclusion, dependsOn evidence.ID, conf evidence.Confidence, prov evidence.Provenance) error {
	r := evidence.NewProvenancedRelationship(evidence.RelEvidenceDep, conclusion, dependsOn, conf, prov)
	if !r.HasProvenance() {
		return ErrNoProvenance
	}
	eg.mu.Lock()
	defer eg.mu.Unlock()
	if _, ok := eg.g.Node(conclusion); !ok {
		return ErrUnknownEndpoint
	}
	if _, ok := eg.g.Node(dependsOn); !ok {
		return ErrUnknownEndpoint
	}
	// Cycle guard: dependsOn must not already depend (transitively) on
	// conclusion, or the new edge closes a loop.
	if eg.dependsOnLocked(dependsOn, conclusion, map[evidence.ID]bool{}) {
		return ErrDependencyCycle
	}
	return eg.g.AddEdge(r)
}

// dependsOnLocked reports whether `from` reaches `target` by following
// evidence-dependency out-edges.
func (eg *Graph) dependsOnLocked(from, target evidence.ID, seen map[evidence.ID]bool) bool {
	if from == target {
		return true
	}
	if seen[from] {
		return false
	}
	seen[from] = true
	for _, e := range eg.g.Out(from) {
		if e.Kind != evidence.RelEvidenceDep {
			continue
		}
		if eg.dependsOnLocked(e.To, target, seen) {
			return true
		}
	}
	return false
}

// RootObservations returns the observation nodes that a conclusion ultimately
// rests on, reached by following evidence-dependency edges transitively. The
// result is sorted and deduplicated.
func (eg *Graph) RootObservations(id evidence.ID) []evidence.ID {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	roots := map[evidence.ID]bool{}
	eg.collectRootsLocked(id, map[evidence.ID]bool{}, roots)
	out := make([]evidence.ID, 0, len(roots))
	for r := range roots {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (eg *Graph) collectRootsLocked(id evidence.ID, seen, roots map[evidence.ID]bool) {
	if seen[id] {
		return
	}
	seen[id] = true
	n, ok := eg.g.Node(id)
	if !ok {
		return
	}
	if n.Kind == KindObservation {
		roots[id] = true
		// An observation can still be refined into further dependencies, but as
		// a root it is recorded here; keep walking in case it bridges to deeper
		// observations.
	}
	for _, e := range eg.g.Out(id) {
		if e.Kind == evidence.RelEvidenceDep {
			eg.collectRootsLocked(e.To, seen, roots)
		}
	}
}

// SharedRoots returns the root observations that conclusions a and b have in
// common. A non-empty result means the two conclusions are NOT independent:
// fusion must not treat them as separate confirmations (H2-GRAPH-04 → FUSE).
func (eg *Graph) SharedRoots(a, b evidence.ID) []evidence.ID {
	ra := eg.RootObservations(a)
	set := make(map[evidence.ID]bool, len(ra))
	for _, r := range ra {
		set[r] = true
	}
	var shared []evidence.ID
	for _, r := range eg.RootObservations(b) {
		if set[r] {
			shared = append(shared, r)
		}
	}
	return shared
}
