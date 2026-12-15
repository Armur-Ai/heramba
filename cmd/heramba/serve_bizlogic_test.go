package main

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/bizlogic"
	"github.com/Armur-Ai/heramba/internal/deception"
	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/intel"
)

// TestServeBizlogicWiring exercises the exact serve-path wiring: deception
// interactions → bizlogic Monitor → intel Ingestor → evidence. It confirms an
// unauthorized (BOLA) touch of a synthetic project lands as evidence while an
// authorized touch of the same shape lands nothing.
func TestServeBizlogicWiring(t *testing.T) {
	ing := intel.NewIngestor(nil, "bizlogic")
	store := ing.Store()
	mon := bizlogic.NewMonitor(deceptionBizlogicSpec(), ing.Emit)
	now := time.Now()

	// Authorized project access (deception world authorized it: no violation note).
	mon.Observe(interactionToRequest(deception.Interaction{
		Time: now, Method: "GET", Path: "/api/projects/p-own", UserID: "u1", SourceKey: "203.0.113.5",
	}))
	if ev, _, _, _ := store.Counts(); ev != 0 {
		t.Fatalf("authorized deception access produced %d evidence event(s), want 0", ev)
	}

	// Unauthorized project access (deception world flagged authz_violation) → BOLA.
	mon.Observe(interactionToRequest(deception.Interaction{
		Time: now.Add(time.Second), Method: "GET", Path: "/api/projects/p-theirs", UserID: "u1", SourceKey: "203.0.113.5", Note: "authz_violation",
	}))
	ev, _, _, _ := store.Counts()
	if ev != 1 {
		t.Fatalf("unauthorized access produced %d evidence event(s), want 1", ev)
	}
	got := store.EventsBySource("u1")
	if len(got) != 1 || got[0].Attributes["bizlogic_kind"] != string(bizlogic.FindingBOLA) {
		t.Fatalf("expected one BOLA evidence event for actor u1, got %+v", got)
	}
	if got[0].Kind != event.KindProbe || got[0].Provenance.Sensor != "bizlogic" {
		t.Fatalf("evidence provenance wrong: kind=%s sensor=%s", got[0].Kind, got[0].Provenance.Sensor)
	}
}

// TestInteractionToRequestOwnership confirms the ownership signal is read from
// the deception world's note, and the actor falls back to the source key.
func TestInteractionToRequestOwnership(t *testing.T) {
	owned := interactionToRequest(deception.Interaction{Method: "GET", Path: "/api/projects/x", UserID: "u1"})
	if !owned.ObjectOwned || owned.ActorID != "u1" {
		t.Fatalf("authorized interaction mis-mapped: %+v", owned)
	}
	bad := interactionToRequest(deception.Interaction{Method: "GET", Path: "/api/projects/x", SourceKey: "ip", Note: "authz_violation"})
	if bad.ObjectOwned || bad.ActorID != "ip" {
		t.Fatalf("unauthorized interaction mis-mapped: %+v", bad)
	}
}
