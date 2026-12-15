package intel_test

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/bizlogic"
	"github.com/Armur-Ai/heramba/internal/intel"
)

// lab04Spec is the lab 04 business-logic oracle: an object-ownership op and a
// two-step purchase workflow. It is reproduced here so the end-to-end wiring
// test uses the same scenarios lab 04 validates the detector against.
func lab04Spec() *bizlogic.Spec {
	return &bizlogic.Spec{
		Operations: []bizlogic.Operation{
			{ID: "getProject", Method: "GET", PathTemplate: "/api/projects/{id}", OwnershipParam: "id", ResourceType: "project"},
			{ID: "createCart", Method: "POST", PathTemplate: "/api/cart"},
			{ID: "checkout", Method: "POST", PathTemplate: "/api/cart/checkout"},
		},
		Workflows: []bizlogic.Workflow{{
			ID: "purchase", Start: "start",
			Transitions: map[string][]bizlogic.Transition{
				"start": {{OpID: "createCart", To: "cart"}},
				"cart":  {{OpID: "checkout", To: "done"}},
			},
		}},
	}
}

// TestBizlogicFlowsThroughIntelIntoEvidence is the H2-SEQ-01 acceptance test:
// a synthetic BOLA/IDOR and a workflow-skip, driven through the bizlogic Monitor
// whose sink is the intel Ingestor, land as evidence; structurally-identical
// AUTHORIZED activity lands nothing.
func TestBizlogicFlowsThroughIntelIntoEvidence(t *testing.T) {
	ing := intel.NewIngestor(nil, "bizlogic")
	store := ing.Store()
	mon := bizlogic.NewMonitor(lab04Spec(), ing.Emit)
	now := time.Now()

	// 1. Authorized object access — must produce no finding and no evidence.
	if fs, err := mon.Observe(bizlogic.Request{Time: now, Method: "GET", Path: "/api/projects/mine", ActorID: "u1", Role: "viewer", ObjectOwned: true}); err != nil || len(fs) != 0 {
		t.Fatalf("authorized access: findings=%+v err=%v", fs, err)
	}
	if ev, _, _, _ := store.Counts(); ev != 0 {
		t.Fatalf("authorized activity produced %d evidence event(s), want 0", ev)
	}

	// 2. BOLA/IDOR — another tenant's object.
	if fs, err := mon.Observe(bizlogic.Request{Time: now.Add(time.Second), Method: "GET", Path: "/api/projects/theirs", ActorID: "u1", Role: "viewer", ObjectOwned: false}); err != nil || len(fs) != 1 {
		t.Fatalf("BOLA: findings=%+v err=%v", fs, err)
	}

	// 3. Workflow skip — checkout before a cart exists (fresh actor).
	if fs, err := mon.Observe(bizlogic.Request{Time: now.Add(2 * time.Second), Method: "POST", Path: "/api/cart/checkout", ActorID: "u2", Role: "member"}); err != nil || len(fs) == 0 {
		t.Fatalf("workflow skip: findings=%+v err=%v", fs, err)
	}

	// Evidence must now hold exactly the two violations (BOLA + sequence).
	ev, _, _, _ := store.Counts()
	if ev != 2 {
		t.Fatalf("evidence holds %d event(s), want 2 (BOLA + sequence)", ev)
	}

	// The BOLA violation is attributed to actor u1 and tagged with the bizlogic
	// sensor and kind — provenance an operator can audit.
	u1 := store.EventsBySource("u1")
	if len(u1) != 1 {
		t.Fatalf("actor u1 has %d evidence event(s), want 1", len(u1))
	}
	se := u1[0]
	if se.Provenance.Sensor != "bizlogic" {
		t.Errorf("evidence sensor=%q, want bizlogic", se.Provenance.Sensor)
	}
	if se.Attributes["bizlogic_kind"] != string(bizlogic.FindingBOLA) {
		t.Errorf("evidence bizlogic_kind=%q, want %q", se.Attributes["bizlogic_kind"], bizlogic.FindingBOLA)
	}

	// The workflow skip is attributed to actor u2.
	if u2 := store.EventsBySource("u2"); len(u2) != 1 || u2[0].Attributes["bizlogic_kind"] != string(bizlogic.FindingSequence) {
		t.Fatalf("actor u2 workflow-skip evidence wrong: %+v", u2)
	}
}
