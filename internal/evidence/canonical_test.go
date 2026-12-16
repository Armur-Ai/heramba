package evidence

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
)

// TestCanonicalFieldsRoundTrip: the canonical fields set via builders survive a
// JSON round-trip and validate.
func TestCanonicalFieldsRoundTrip(t *testing.T) {
	prov := Provenance{Sensor: "auth", ObservedAt: time.Now().UTC(), RecordedAt: time.Now().UTC()}
	e := NewSecurityEvent(event.KindProbe, event.SeverityMedium, "198.51.100.7", prov).
		WithTenant("acme").
		WithSourceType("auth").
		WithRefs(Refs{Identity: "svc-bot", Session: "sess-1", Resource: "db:orders"}).
		WithCategory(CatAuthentication, ActAuth).
		WithOutcome(OutcomeFailure).
		WithDataClass(ClassInternal).
		WithCorrelationID("inc-42").
		WithPolicyVersion("pol-v3")
	e.Confidence = 0.4

	if err := e.Validate(); err != nil {
		t.Fatalf("canonical event should validate: %v", err)
	}
	// Accessors map to provenance without duplicating storage.
	if e.SensorID() != "auth" || e.ObservedAt() != prov.ObservedAt || e.IngestedAt() != prov.RecordedAt {
		t.Fatal("canonical accessors did not map to provenance")
	}

	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back SecurityEvent
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.Tenant != "acme" || back.Refs.Identity != "svc-bot" || back.EventCategory != CatAuthentication ||
		back.Outcome != OutcomeFailure || back.DataClassification != ClassInternal ||
		back.CorrelationID != "inc-42" || back.PolicyVersion != "pol-v3" {
		t.Fatalf("canonical fields not preserved: %+v", back)
	}
}

// TestValidateRejectsUnknownEnums: an out-of-vocabulary outcome/class is caught.
func TestValidateRejectsUnknownEnums(t *testing.T) {
	prov := Provenance{Sensor: "edge", ObservedAt: time.Now().UTC()}
	e := NewSecurityEvent(event.KindProbe, event.SeverityLow, "x", prov)
	e.Outcome = Outcome("teleported")
	if err := e.Validate(); err == nil {
		t.Fatal("unknown outcome should be rejected")
	}
	e.Outcome = OutcomeUnknown
	e.DataClassification = DataClass("ultra")
	if err := e.Validate(); err == nil {
		t.Fatal("unknown data classification should be rejected")
	}
}

// TestEmptyCanonicalFieldsStillValid: an event with none of the new fields set
// (an existing producer) is unaffected.
func TestEmptyCanonicalFieldsStillValid(t *testing.T) {
	prov := Provenance{Sensor: "edge", ObservedAt: time.Now().UTC()}
	e := NewSecurityEvent(event.KindDecoyHit, event.SeverityHigh, "k", prov)
	e.Confidence = 1
	if err := e.Validate(); err != nil {
		t.Fatalf("minimal event should validate: %v", err)
	}
	if !e.Refs.Empty() {
		t.Fatal("refs should be empty by default")
	}
}
