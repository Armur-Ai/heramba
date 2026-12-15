package main

import (
	"context"
	"net"
	"testing"

	"github.com/Armur-Ai/heramba/internal/egress"
	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/intel"
)

// stubDial returns without touching the network (observe mode still dials).
func stubDial(context.Context, string, string) (net.Conn, error) { return nil, nil }

// A firewall block must land in the EVIDENCE pipeline (not just a raw sink):
// the emitted event is lifted by intel.Ingestor into the evidence store
// (H3-ENF-03 "blocks emit high-signal events into the evidence pipeline").
func TestEgressBlockFeedsEvidencePipeline(t *testing.T) {
	store := evidence.NewStore()
	ingestor := intel.NewIngestor(store, "edge")

	fw := egress.NewWithMode(egress.ModeEnforce, []string{"ok.example"}, ingestor, nil)
	if _, err := fw.DialContext(context.Background(), "tcp", "evil.example:443"); err == nil {
		t.Fatal("enforce mode should block a non-allowlisted host")
	}

	events, _, _, _ := store.Counts()
	if events < 1 {
		t.Fatalf("the egress block should have been lifted into the evidence store, got %d events", events)
	}
	if got := store.EventsBySource("app"); len(got) < 1 {
		t.Fatalf("the evidence store should hold the egress event keyed by source, got %d", len(got))
	}
}

// Observe-mode firewall observations also reach the evidence pipeline (without
// blocking), so operators can see what a deny-by-default policy would stop.
func TestEgressObserveFeedsEvidencePipeline(t *testing.T) {
	store := evidence.NewStore()
	ingestor := intel.NewIngestor(store, "edge")

	fw := egress.NewWithMode(egress.ModeObserve, []string{"ok.example"}, ingestor, stubDial)
	if _, err := fw.DialContext(context.Background(), "tcp", "evil.example:443"); err != nil {
		t.Fatalf("observe mode must not block: %v", err)
	}
	if events, _, _, _ := store.Counts(); events < 1 {
		t.Fatalf("observe-mode out-of-policy dial should reach the evidence store, got %d events", events)
	}
}
