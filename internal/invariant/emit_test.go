package invariant

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

func violationResult(holds bool) Result {
	return Result{
		InvariantID: "sa-not-admin",
		Name:        "service account not admin",
		Category:    CategoryIdentity,
		Severity:    event.SeverityHigh,
		Subject:     Ref{Kind: "service_account", ID: "ci"},
		Holds:       holds,
		Detail:      "roles holds forbidden value(s) {admin}",
	}
}

func TestEmitViolationObservationAndFact(t *testing.T) {
	store := evidence.NewStore()
	em := NewEmitter(store)
	v := Violation{Result: violationResult(false), At: time.Now().UTC(), Remediation: RemediationOpen}

	id, err := em.EmitViolation(v)
	if err != nil {
		t.Fatalf("emit: %v", err)
	}
	if id == "" {
		t.Fatal("expected an observation id")
	}
	se, ok := store.Event(id)
	if !ok {
		t.Fatal("observation not stored")
	}
	if se.Kind != event.KindInvariantViolation || se.Confidence != 1.0 {
		t.Errorf("unexpected event: kind=%v conf=%v", se.Kind, se.Confidence)
	}
	if se.Attributes["invariant_id"] != "sa-not-admin" ||
		se.Attributes["remediation_status"] != string(RemediationOpen) ||
		se.Attributes["subject_id"] != "ci" {
		t.Errorf("attributes missing/wrong: %v", se.Attributes)
	}
	if se.Stage != evidence.StageUnknown {
		t.Errorf("violation must not assert an attack stage, got %q", se.Stage)
	}

	// exactly one Observation + one Fact, and no hypothesis (never an identity
	// or attack claim).
	events, facts, hyps, _ := store.Counts()
	if events != 1 || facts != 1 {
		t.Fatalf("want 1 event + 1 fact, got events=%d facts=%d", events, facts)
	}
	if hyps != 0 {
		t.Fatalf("invariant violations must emit no hypothesis, got %d", hyps)
	}
}

func TestEmitSkipsHoldingAndSuppressed(t *testing.T) {
	store := evidence.NewStore()
	em := NewEmitter(store)

	// a result that holds raises nothing
	if id, err := em.EmitViolation(Violation{Result: violationResult(true)}); err != nil || id != "" {
		t.Errorf("holding result should emit nothing: id=%q err=%v", id, err)
	}
	// a suppressed violation raises nothing (the H4-INV-03 AC)
	exc := &Exception{ID: "e", InvariantID: "sa-not-admin", Reason: "break-glass", Approver: "alice"}
	v := Violation{Result: violationResult(false), Remediation: RemediationSuppressed, Exception: exc}
	if id, err := em.EmitViolation(v); err != nil || id != "" {
		t.Errorf("suppressed violation should emit nothing: id=%q err=%v", id, err)
	}
	if events, facts, _, _ := store.Counts(); events != 0 || facts != 0 {
		t.Fatalf("store should be empty: events=%d facts=%d", events, facts)
	}
}
