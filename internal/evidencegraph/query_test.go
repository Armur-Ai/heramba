package evidencegraph

import (
	"strings"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// H2-GRAPH-06 acceptance: "why is this an incident?" returns the supporting
// subgraph (observations, hypotheses, the policy violation) with confidences,
// and the explanation marks observed vs inferred links.
func TestExplainIncident(t *testing.T) {
	eg := New()
	now := time.Now().UTC()

	eg.AddEntity("incident-1", KindIncident, "possible account-takeover", now)
	eg.AddEntity("obs-login", KindObservation, "login from new ASN", now.Add(-2*time.Minute))
	eg.AddEntity("obs-decoy", KindObservation, "touched canary token", now.Add(-time.Minute))
	eg.AddEntity("policy-1", KindFinding, "MFA-required invariant", now)

	hyp := evidence.NewHypothesis("single actor driving both sessions", 0.7, time.Hour)
	eg.AddHypothesis(hyp)

	// Wire the support chain.
	//   obs-login --supports--> hyp ; obs-decoy --supports--> hyp
	//   hyp --supports--> incident ; policy-1 --policy_violation--> incident
	//   hyp --evidence_dependency--> obs-login, obs-decoy (the fusion DAG)
	mustE(t, eg, evidence.RelSupports, "obs-login", hyp.ID, 0.6)
	mustE(t, eg, evidence.RelSupports, "obs-decoy", hyp.ID, 0.9)
	mustE(t, eg, evidence.RelSupports, hyp.ID, "incident-1", 0.7)
	mustE(t, eg, evidence.RelPolicyViolation, "policy-1", "incident-1", 1.0)
	mustDep(t, eg, hyp.ID, "obs-login")
	mustDep(t, eg, hyp.ID, "obs-decoy")

	sg := eg.SupportingSubgraph("incident-1")
	// Root + 2 observations + hypothesis + policy finding = 5 nodes.
	if len(sg.Nodes) != 5 {
		t.Fatalf("subgraph has %d nodes, want 5: %+v", len(sg.Nodes), sg.Nodes)
	}
	if len(sg.Edges) < 4 {
		t.Fatalf("subgraph has %d edges, want >=4", len(sg.Edges))
	}

	trace := eg.Explain("incident-1")
	for _, want := range []string{"possible account-takeover", "single actor driving both sessions", "confidence 0.70", "inferred", "observed"} {
		if !strings.Contains(trace, want) {
			t.Fatalf("trace missing %q:\n%s", want, trace)
		}
	}
}

// After retraction, the explanation flags the retracted observation.
func TestExplainShowsRetraction(t *testing.T) {
	eg := New()
	now := time.Now().UTC()
	eg.AddEntity("inc", KindIncident, "inc", now)
	eg.AddEntity("obs", KindObservation, "obs", now)
	hyp := evidence.NewHypothesis("h", 0.8, time.Hour)
	eg.AddHypothesis(hyp)
	mustE(t, eg, evidence.RelSupports, hyp.ID, "inc", 0.8)
	mustDep(t, eg, hyp.ID, "obs")

	if _, err := eg.Retract("obs", "bad source"); err != nil {
		t.Fatalf("Retract: %v", err)
	}
	trace := eg.Explain("inc")
	if !strings.Contains(trace, "RETRACTED") {
		t.Fatalf("trace should flag the retracted observation:\n%s", trace)
	}
}

func mustE(t *testing.T, eg *Graph, k evidence.RelKind, from, to evidence.ID, conf evidence.Confidence) {
	t.Helper()
	if err := eg.AddEdge(evidence.NewProvenancedRelationship(k, from, to, conf, prov())); err != nil {
		t.Fatalf("AddEdge %s %s->%s: %v", k, from, to, err)
	}
}
