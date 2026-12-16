package evidence

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
)

// v1Event is a pre-canonical producer's view of a SecurityEvent: the v1 field
// set only, with schema 1. It stands in for an old binary writing an old log.
type v1Event struct {
	Schema     int               `json:"schema"`
	ID         ID                `json:"id"`
	Kind       event.Kind        `json:"kind"`
	Severity   event.Severity    `json:"severity"`
	Stage      Stage             `json:"stage"`
	SourceKey  string            `json:"source_key"`
	Target     string            `json:"target,omitempty"`
	Confidence Confidence        `json:"confidence"`
	Detail     string            `json:"detail,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Provenance Provenance        `json:"provenance"`
}

// TestV1ProducerV2ReaderInterop is the H1-EVT-02 acceptance test: a v1 producer
// writes a schema-1 record; the current (v2) reader migrates it forward, the
// migration enriches it (category derived from kind), and it validates at v2.
func TestV1ProducerV2ReaderInterop(t *testing.T) {
	prod := v1Event{
		Schema:     1,
		ID:         NewID("se"),
		Kind:       event.KindDecoyHit,
		Severity:   event.SeverityHigh,
		Stage:      StageDeceptionTouch,
		SourceKey:  "198.51.100.5",
		Target:     "/.env",
		Confidence: 1.0,
		Provenance: Provenance{Sensor: "edge", ObservedAt: time.Now().UTC(), RecordedAt: time.Now().UTC()},
	}
	wire, err := json.Marshal(prod)
	if err != nil {
		t.Fatalf("v1 marshal: %v", err)
	}

	// v2 reader decodes into the current struct (unknown-to-v1 fields absent).
	var got SecurityEvent
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatalf("v2 unmarshal: %v", err)
	}
	if got.Schema != 1 {
		t.Fatalf("expected on-wire schema 1, got %d", got.Schema)
	}
	migrated, err := MigrateEvent(got)
	if err != nil {
		t.Fatalf("migrate v1->v2: %v", err)
	}
	if migrated.Schema != SchemaVersion {
		t.Fatalf("migrated schema = %d, want %d", migrated.Schema, SchemaVersion)
	}
	// Enrichment: v1 left EventCategory unset; migration derived it from the kind.
	if migrated.EventCategory != CatDeception {
		t.Fatalf("migration did not enrich category: %q", migrated.EventCategory)
	}
	if err := migrated.Validate(); err != nil {
		t.Fatalf("migrated event should validate at current schema: %v", err)
	}
}

// TestV1ReaderIgnoresUnknownV2Fields: an old reader (the v1 struct) decodes a v2
// record and simply ignores the fields it does not know — backward reading.
func TestV1ReaderIgnoresUnknownV2Fields(t *testing.T) {
	v2 := NewSecurityEvent(event.KindProbe, event.SeverityLow, "k",
		Provenance{Sensor: "auth", ObservedAt: time.Now().UTC()}).
		WithTenant("acme").WithCategory(CatAuthentication, ActAuth).WithCorrelationID("inc-9")
	wire, _ := json.Marshal(v2)

	var old v1Event
	if err := json.Unmarshal(wire, &old); err != nil {
		t.Fatalf("v1 reader should tolerate v2 record: %v", err)
	}
	if old.SourceKey != "k" || old.Kind != event.KindProbe {
		t.Fatalf("v1 reader lost known fields: %+v", old)
	}
}

// TestMigrationRejectsOutOfRange: a future schema and a sub-minimum schema both
// fail closed rather than being silently reinterpreted.
func TestMigrationRejectsOutOfRange(t *testing.T) {
	e := NewSecurityEvent(event.KindProbe, event.SeverityLow, "k",
		Provenance{Sensor: "edge", ObservedAt: time.Now().UTC()})
	e.Schema = SchemaVersion + 5
	if _, err := MigrateEvent(e); err == nil {
		t.Fatal("future schema should be rejected")
	}
	e.Schema = MinSchemaVersion - 1
	if _, err := MigrateEvent(e); err == nil {
		t.Fatal("sub-minimum schema should be rejected")
	}
}

// TestStoreLoadMigratesV1: a persisted v1 log line is migrated on load so the
// store ends up holding a valid current-schema event.
func TestStoreLoadMigratesV1(t *testing.T) {
	prod := v1Event{
		Schema: 1, ID: NewID("se"), Kind: event.KindEgressBlocked, Severity: event.SeverityHigh,
		Stage: StageExfiltration, SourceKey: "10.0.0.9", Confidence: 0.9,
		Provenance: Provenance{Sensor: "egress", ObservedAt: time.Now().UTC(), RecordedAt: time.Now().UTC()},
	}
	rec, _ := json.Marshal(prod)
	env, _ := json.Marshal(envelope{Schema: 1, Type: TypeSecurityEvent, Record: rec})

	s := NewStore()
	skipped, err := s.loadBytes(append(env, '\n'))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if skipped != 0 {
		t.Fatalf("v1 record should migrate, not skip (skipped=%d)", skipped)
	}
	got, ok := s.Event(prod.ID)
	if !ok {
		t.Fatal("migrated event not stored")
	}
	if got.Schema != SchemaVersion || got.EventCategory != CatEgress {
		t.Fatalf("stored event not migrated: schema=%d cat=%q", got.Schema, got.EventCategory)
	}
}
