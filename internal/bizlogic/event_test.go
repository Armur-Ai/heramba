package bizlogic

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
)

func TestFindingEventCarriesEvidence(t *testing.T) {
	now := time.Date(2026, 12, 15, 18, 40, 0, 0, time.UTC)
	f := Finding{
		Kind:        FindingBOLA,
		OpID:        "getProject",
		ActorID:     "u1",
		Method:      "GET",
		Path:        "/api/projects/theirs",
		Time:        now,
		Explanation: "actor accessed another tenant's project",
		Sequence:    []string{"getProject"},
	}
	e := f.Event()

	if e.Kind != event.KindProbe {
		t.Fatalf("kind=%s, want probe", e.Kind)
	}
	if e.Severity != event.SeverityMedium {
		t.Fatalf("BOLA severity=%s, want medium", e.Severity)
	}
	if e.Source != "u1" {
		t.Fatalf("source=%q, want actor u1", e.Source)
	}
	if !e.Time.Equal(now) {
		t.Fatalf("time=%v, want %v", e.Time, now)
	}
	if e.Confidence <= 0 || e.Confidence >= 1 {
		t.Fatalf("confidence=%v, want high-but-not-certain", e.Confidence)
	}
	for k, want := range map[string]string{
		"sensor":        Sensor,
		"bizlogic_kind": string(FindingBOLA),
		"op_id":         "getProject",
		"method":        "GET",
		"source_kind":   "actor",
	} {
		if got := e.Labels[k]; got != want {
			t.Errorf("label %q=%q, want %q", k, got, want)
		}
	}
}

func TestSeverityByKind(t *testing.T) {
	cases := map[FindingKind]event.Severity{
		FindingBOLA:      event.SeverityMedium,
		FindingPrivilege: event.SeverityMedium,
		FindingSequence:  event.SeverityMedium,
		FindingUnknownOp: event.SeverityLow,
	}
	for k, want := range cases {
		if got := severityFor(k); got != want {
			t.Errorf("severityFor(%s)=%s, want %s", k, got, want)
		}
	}
}

func TestEventsPreservesOrder(t *testing.T) {
	fs := []Finding{
		{Kind: FindingBOLA, ActorID: "a"},
		{Kind: FindingSequence, ActorID: "b"},
	}
	evs := Events(fs)
	if len(evs) != 2 || evs[0].Source != "a" || evs[1].Source != "b" {
		t.Fatalf("Events did not preserve order: %+v", evs)
	}
}
