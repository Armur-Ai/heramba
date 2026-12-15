package evidencegraph

import (
	"sort"
	"time"

	"github.com/Armur-Ai/heramba/internal/campaign"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

// AddHypothesis inserts a hypothesis as a node and registers it so the graph can
// demote it if evidence it rests on is later retracted (H2-GRAPH-05). The node
// is timed at the hypothesis's creation.
func (eg *Graph) AddHypothesis(h *evidence.Hypothesis) {
	if h == nil {
		return
	}
	eg.mu.Lock()
	defer eg.mu.Unlock()
	eg.g.AddNode(campaign.Node{ID: h.ID, Kind: KindHypothesis, Label: h.Statement, Time: h.CreatedAt.UTC()})
	eg.trackLocked(h.ID)
	eg.hyps[h.ID] = h
	eg.compactLocked()
}

// Retract invalidates an observation and propagates the consequence to every
// conclusion that depends on it (H2-GRAPH-05, brief §12). For each dependent
// hypothesis it records a contradiction edge from the retracted observation and
// demotes the hypothesis:
//
//   - withdraw — if every root observation the hypothesis rests on is now
//     retracted, the hypothesis is rejected (its entire basis is gone);
//   - revise — if some valid roots remain, confidence is pulled down but the
//     hypothesis stays open for re-evaluation.
//
// It returns the IDs of the demoted conclusions, sorted. Retraction is honest:
// absence of evidence demotes a conclusion, it never silently deletes it.
func (eg *Graph) Retract(observation evidence.ID, reason string) ([]evidence.ID, error) {
	eg.mu.Lock()
	defer eg.mu.Unlock()
	if _, ok := eg.g.Node(observation); !ok {
		return nil, ErrUnknownEndpoint
	}
	eg.retracted[observation] = true

	// Find every conclusion that depends (transitively) on this observation by
	// walking evidence-dependency edges upward (In-direction).
	dependents := map[evidence.ID]bool{}
	eg.dependentsLocked(observation, map[evidence.ID]bool{}, dependents)

	now := time.Now().UTC()
	prov := evidence.Provenance{Sensor: "evidencegraph/retract", RawRef: reason, ObservedAt: now, RecordedAt: now}

	var demoted []evidence.ID
	for id := range dependents {
		h, ok := eg.hyps[id]
		if !ok {
			continue // a dependent finding without a registered hypothesis: nothing to demote in place
		}
		// Record the contradiction as a first-class edge: observation -> hypothesis.
		_ = eg.g.AddEdge(evidence.NewProvenancedRelationship(evidence.RelContradicts, observation, id, 1.0, prov))

		// Decide withdraw vs revise from the remaining, non-retracted roots.
		remaining := eg.validRootsLocked(id)
		if len(remaining) == 0 {
			h.Contradict(evidence.EvidenceRef{ID: observation, Note: reason}, 1.0)
			h.Status = evidence.StatusRejected
		} else {
			h.Contradict(evidence.EvidenceRef{ID: observation, Note: reason}, 0.5)
		}
		h.UpdatedAt = now
		demoted = append(demoted, id)
	}
	sort.Slice(demoted, func(i, j int) bool { return demoted[i] < demoted[j] })
	return demoted, nil
}

// dependentsLocked collects every node that reaches `obs` through
// evidence-dependency edges (the conclusions resting on it).
func (eg *Graph) dependentsLocked(obs evidence.ID, seen, out map[evidence.ID]bool) {
	for _, e := range eg.g.In(obs) {
		if e.Kind != evidence.RelEvidenceDep {
			continue
		}
		if seen[e.From] {
			continue
		}
		seen[e.From] = true
		out[e.From] = true
		eg.dependentsLocked(e.From, seen, out)
	}
}

// validRootsLocked returns a conclusion's root observations that have not been
// retracted.
func (eg *Graph) validRootsLocked(id evidence.ID) []evidence.ID {
	roots := map[evidence.ID]bool{}
	eg.collectRootsLocked(id, map[evidence.ID]bool{}, roots)
	var valid []evidence.ID
	for r := range roots {
		if !eg.retracted[r] {
			valid = append(valid, r)
		}
	}
	return valid
}

// Hypothesis returns the registered hypothesis for a node, if any.
func (eg *Graph) Hypothesis(id evidence.ID) (*evidence.Hypothesis, bool) {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	h, ok := eg.hyps[id]
	return h, ok
}

// Retracted reports whether an observation has been retracted.
func (eg *Graph) Retracted(id evidence.ID) bool {
	eg.mu.RLock()
	defer eg.mu.RUnlock()
	return eg.retracted[id]
}
