package evidencegraph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Armur-Ai/heramba/internal/campaign"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

// Subgraph is the supporting evidence for a conclusion: the nodes and edges that
// explain it, with confidences intact. It is what the "why is this an incident?"
// query returns (H2-GRAPH-06).
type Subgraph struct {
	Root  evidence.ID
	Nodes []campaign.Node
	Edges []evidence.Relationship
}

// explanatory edge kinds — those that carry *why* a conclusion holds. Following
// them backward reconstructs the support chain.
func isExplanatory(k evidence.RelKind) bool {
	switch k {
	case evidence.RelSupports, evidence.RelContradicts, evidence.RelEvidenceDep,
		evidence.RelObservedAccess, evidence.RelPolicyViolation, evidence.RelActionAssoc,
		evidence.RelAuthentication, evidence.RelPartOf:
		return true
	default:
		return false
	}
}

// SupportingSubgraph returns the subgraph that supports a conclusion: every node
// reachable from it by walking supporting edges inward (predecessors that point
// at it) and evidence-dependency edges outward (the observations it rests on).
// The result is deterministic — nodes sorted by time then ID, edges by endpoints.
func (eg *Graph) SupportingSubgraph(root evidence.ID) Subgraph {
	eg.mu.RLock()
	defer eg.mu.RUnlock()

	seen := map[evidence.ID]bool{}
	nodes := map[evidence.ID]campaign.Node{}
	edgeSet := map[string]evidence.Relationship{}

	var visit func(id evidence.ID)
	visit = func(id evidence.ID) {
		if seen[id] {
			return
		}
		seen[id] = true
		if n, ok := eg.g.Node(id); ok {
			nodes[id] = n
		}
		// Predecessors: edges pointing at this node explain it.
		for _, e := range eg.g.In(id) {
			if !isExplanatory(e.Kind) {
				continue
			}
			edgeSet[edgeKey(e)] = e
			visit(e.From)
		}
		// Dependencies: observations this node rests on.
		for _, e := range eg.g.Out(id) {
			if e.Kind != evidence.RelEvidenceDep {
				continue
			}
			edgeSet[edgeKey(e)] = e
			visit(e.To)
		}
	}
	visit(root)

	sg := Subgraph{Root: root}
	for _, n := range nodes {
		sg.Nodes = append(sg.Nodes, n)
	}
	sort.Slice(sg.Nodes, func(i, j int) bool {
		if !sg.Nodes[i].Time.Equal(sg.Nodes[j].Time) {
			return sg.Nodes[i].Time.Before(sg.Nodes[j].Time)
		}
		return sg.Nodes[i].ID < sg.Nodes[j].ID
	})
	for _, e := range edgeSet {
		sg.Edges = append(sg.Edges, e)
	}
	sort.Slice(sg.Edges, func(i, j int) bool {
		if sg.Edges[i].From != sg.Edges[j].From {
			return sg.Edges[i].From < sg.Edges[j].From
		}
		if sg.Edges[i].To != sg.Edges[j].To {
			return sg.Edges[i].To < sg.Edges[j].To
		}
		return sg.Edges[i].Kind < sg.Edges[j].Kind
	})
	return sg
}

func edgeKey(e evidence.Relationship) string {
	return string(e.From) + "|" + string(e.To) + "|" + string(e.Kind)
}

// Explain renders a provenance-honest, human-readable trace answering "why is
// this an incident?" — the supporting subgraph with confidences, marking which
// links are observed and which are inferred, and flagging retracted roots and
// contradictions so nothing inferred is mistaken for proven (H2-GRAPH-06).
func (eg *Graph) Explain(root evidence.ID) string {
	sg := eg.SupportingSubgraph(root)

	eg.mu.RLock()
	defer eg.mu.RUnlock()

	var b strings.Builder
	rootNode, ok := eg.g.Node(root)
	if !ok {
		return fmt.Sprintf("unknown node %q", root)
	}
	fmt.Fprintf(&b, "Why %s %q?\n", rootNode.Kind, firstNonEmpty(rootNode.Label, string(root)))
	b.WriteString("  supporting entities:\n")
	for _, n := range sg.Nodes {
		if n.ID == root {
			continue
		}
		line := fmt.Sprintf("    - [%s] %s", n.Kind, firstNonEmpty(n.Label, string(n.ID)))
		if h, ok := eg.hyps[n.ID]; ok {
			line += fmt.Sprintf(" (confidence %.2f, uncertainty %.2f, status %s)", float64(h.Confidence), h.Uncertainty, h.Status)
		}
		if n.Kind == KindObservation && eg.retracted[n.ID] {
			line += " ⚠ RETRACTED"
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("  supporting links:\n")
	for _, e := range sg.Edges {
		tag := "observed"
		if e.IsInference() {
			tag = "inferred"
		}
		if e.Kind == evidence.RelContradicts {
			tag = "contradiction"
		}
		fmt.Fprintf(&b, "    - %s --%s--> %s  [%s, conf %.2f]\n", short(e.From), e.Kind, short(e.To), tag, float64(e.Confidence))
	}
	return b.String()
}

func short(id evidence.ID) string {
	s := string(id)
	if len(s) > 24 {
		return s[:24]
	}
	return s
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if strings.TrimSpace(x) != "" {
			return x
		}
	}
	return ""
}
