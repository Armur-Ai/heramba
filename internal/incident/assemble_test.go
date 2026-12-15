package incident

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

// TestAssembleFromSeededEvidenceAndShadowAction is the H4-REC-05 acceptance
// test: seed real evidence, run the real (shadow) decision engine over it, then
// Assemble an incident from the store + the audited executions and render the
// report. The chain and the action must appear.
func TestAssembleFromSeededEvidenceAndShadowAction(t *testing.T) {
	// The observation precedes the (time.Now()-stamped) shadow actions.
	t0 := time.Now().UTC().Add(-time.Minute)

	// Seed the evidence store with a real decoy-hit observation.
	store := evidence.NewStore()
	ev := evidence.FromDetection(
		event.Deception(event.KindDecoyHit, "203.0.113.5", "/.env", "decoy probe"), "edge", "raw-1")
	ev.Provenance.ObservedAt = t0
	if err := store.PutEvent(ev); err != nil {
		t.Fatalf("seed event: %v", err)
	}

	// Run the real decision engine in SHADOW mode over the situation: it plans,
	// validates and audits bounded actions but enforces nothing.
	planner := strategy.DefaultPlanner()
	eng := strategy.NewEngine(strategy.DefaultPolicy(), strategy.ModeShadow, strategy.NewRecordingExecutor())
	sit := strategy.Situation{
		SourceKey:         "203.0.113.5",
		DeceptionHit:      true,
		HighSeverityCount: 1,
		Evidence:          []evidence.EvidenceRef{{ID: ev.ID, Note: "decoy hit"}},
	}
	for _, act := range planner.Plan(sit) {
		eng.Submit(act)
	}
	execs := eng.Audit()
	if len(execs) == 0 {
		t.Fatal("shadow engine produced no executions to assemble")
	}

	inc := Assemble(store, execs, AssembleOptions{
		Title:        "decoy enumeration",
		Retention:    RetentionPolicy{MaxAge: 90 * 24 * time.Hour},
		SourceHealth: map[string]string{"203.0.113.5": "ok"},
	})

	if inc.ID == "" {
		t.Fatal("assembled incident must have an id")
	}
	// The observation must be present as the first (earliest) entry.
	if len(inc.Entries) == 0 || inc.Entries[0].Stage != StageObservation {
		t.Fatalf("first entry should be the observation, got %+v", inc.Entries)
	}
	// Every shadow action must be folded in with a proposed + outcome entry.
	var sawProposed, sawOutcome bool
	for _, e := range inc.Entries {
		switch e.Stage {
		case StageProposed:
			sawProposed = true
		case StageOutcome:
			sawOutcome = true
		}
	}
	if !sawProposed || !sawOutcome {
		t.Fatalf("action chain incomplete: proposed=%v outcome=%v", sawProposed, sawOutcome)
	}
	if len(inc.Actions) != len(execs) {
		t.Fatalf("assembled %d action views, want %d", len(inc.Actions), len(execs))
	}

	// The shadow actions cite the seeded evidence.
	if !inc.AllConsequentialHaveEvidence() {
		t.Error("shadow actions should all cite the seeded evidence")
	}

	// Render the report — markdown and JSON.
	var md, js bytes.Buffer
	if err := inc.WriteMarkdown(&md); err != nil {
		t.Fatalf("render markdown: %v", err)
	}
	if err := inc.WriteJSON(&js); err != nil {
		t.Fatalf("render json: %v", err)
	}
	for _, want := range []string{"Investigation timeline", "decoy enumeration", "203.0.113.5"} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("markdown report missing %q", want)
		}
	}
}

// TestAssembleFoldsCitedHypothesis confirms that when an action cites a stored
// hypothesis, the hypothesis is folded in as an inference entry and the action
// derives from it.
func TestAssembleFoldsCitedHypothesis(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 19, 10, 0, 0, time.UTC)
	store := evidence.NewStore()

	h := evidence.NewHypothesis("203.0.113.5 is enumerating", 0.7, time.Hour)
	h.ID = "hyp-1"
	h.CreatedAt = t0
	h.Contradicting = []evidence.EvidenceRef{{ID: "ev-x"}}
	if err := store.PutHypothesis(h); err != nil {
		t.Fatalf("seed hypothesis: %v", err)
	}

	ax := strategy.ActionExecution{
		Action: strategy.Action{
			ID:        "act-1",
			Type:      strategy.ActionRateLimit,
			Scope:     strategy.Scope{SourceKey: "203.0.113.5"},
			Impact:    strategy.ImpactLow,
			Duration:  10 * time.Minute,
			CreatedAt: t0.Add(time.Second),
			Evidence:  []evidence.EvidenceRef{{ID: "hyp-1"}},
		},
		Status:        strategy.StatusDryRun,
		Decision:      strategy.Decision{Verdict: strategy.VerdictAllow},
		RollbackToken: "rbk-1",
	}

	inc := Assemble(store, []strategy.ActionExecution{ax}, AssembleOptions{ID: "inc-1", Title: "t"})

	var sawHyp bool
	for _, e := range inc.Entries {
		if e.Stage == StageHypothesis && e.ID == "hyp-1" {
			sawHyp = true
			if e.Observed {
				t.Error("hypothesis entry must be inferred, not observed")
			}
			if e.Contradicts != 1 {
				t.Errorf("hypothesis should show 1 contradicting ref, got %d", e.Contradicts)
			}
		}
	}
	if !sawHyp {
		t.Fatal("cited hypothesis was not folded into the incident")
	}
	// The action's causal chain must include the hypothesis it derived from.
	chain := inc.Explain("act-1")
	var ids []string
	for _, e := range chain {
		ids = append(ids, e.ID)
	}
	if !strings.Contains(strings.Join(ids, ","), "hyp-1") {
		t.Fatalf("Explain(act-1) missing the cited hypothesis: %v", ids)
	}
}
