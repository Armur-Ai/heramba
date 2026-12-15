package integrity

import (
	"strings"
	"testing"

	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

func TestEmitDriftWritesObservationAndFact(t *testing.T) {
	store := evidence.NewStore()
	em := NewEmitter(store)

	baseline := mustManifest(t, 1, sampleState(CategorySecurityPolicy, "egress", "deny"))
	current := mustManifest(t, 1, sampleState(CategorySecurityPolicy, "egress", "allow"))
	ev, _ := Evaluate(baseline, current, NewStaticAuthorizer(), testTime, 2)

	ids, err := em.EmitEvaluation(ev)
	if err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(ids) != 1 {
		t.Fatalf("expected 1 observation, got %d", len(ids))
	}
	events, facts, hyps, _ := store.Counts()
	if events != 1 || facts != 1 {
		t.Fatalf("expected 1 event + 1 fact, got events=%d facts=%d", events, facts)
	}
	// It must never emit a confident identity/attack hypothesis.
	if hyps != 0 {
		t.Fatalf("drift must not emit a hypothesis, got %d", hyps)
	}

	se, ok := store.Event(ids[0])
	if !ok {
		t.Fatal("observation not stored")
	}
	if se.Kind != event.KindIntegrityDrift {
		t.Errorf("kind = %q, want integrity_drift", se.Kind)
	}
	if se.Severity != event.SeverityHigh {
		t.Errorf("security_policy drift should be High severity, got %v", se.Severity)
	}
	if se.Stage != evidence.StageUnknown {
		t.Errorf("drift must not assert an attack stage, got %q", se.Stage)
	}
	if se.Provenance.Sensor != Sensor {
		t.Errorf("sensor = %q, want %q", se.Provenance.Sensor, Sensor)
	}
	if se.Attributes["authorized"] != "false" || se.Attributes["change_type"] != string(ChangeModified) {
		t.Errorf("unexpected attributes: %+v", se.Attributes)
	}
	if !strings.Contains(se.Detail, "egress") || !strings.Contains(se.Detail, "content changed") {
		t.Errorf("detail should explain exactly what differs, got %q", se.Detail)
	}
}

func TestEmitDriftSeverityByCategory(t *testing.T) {
	cases := map[Category]event.Severity{
		CategoryToolPermissions:     event.SeverityHigh,
		CategoryIdentityPermissions: event.SeverityHigh,
		CategoryDeploymentManifest:  event.SeverityMedium,
		CategoryCriticalAppState:    event.SeverityLow,
	}
	for cat, want := range cases {
		store := evidence.NewStore()
		em := NewEmitter(store)
		c := Change{Type: ChangeModified, Category: cat, Key: "k", OldHash: "a", NewHash: "b"}
		id, err := em.EmitDrift(1, c, testTime)
		if err != nil {
			t.Fatalf("emit %s: %v", cat, err)
		}
		se, _ := store.Event(id)
		if se.Severity != want {
			t.Errorf("%s: severity = %v, want %v", cat, se.Severity, want)
		}
	}
}

func TestEmitAuthorizedChangeRaisesNoEvidence(t *testing.T) {
	store := evidence.NewStore()
	em := NewEmitter(store)
	baseline := mustManifest(t, 1, sampleState(CategoryAppConfig, "k", "old"))
	current := mustManifest(t, 1, sampleState(CategoryAppConfig, "k", "new"))
	auth := NewStaticAuthorizer(AuthorizedChange{ID: "ok", Keys: []string{"k"}})

	ev, _ := Evaluate(baseline, current, auth, testTime, 2)
	ids, err := em.EmitEvaluation(ev)
	if err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(ids) != 0 {
		t.Fatalf("authorised change must raise no evidence, got %d", len(ids))
	}
	events, facts, _, _ := store.Counts()
	if events != 0 || facts != 0 {
		t.Fatalf("store should be empty after authorised change, got events=%d facts=%d", events, facts)
	}
}
