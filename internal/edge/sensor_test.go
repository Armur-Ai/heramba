package edge

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Armur-Ai/heramba/internal/alert"
	"github.com/Armur-Ai/heramba/internal/config"
	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence/sensor"
)

// TestEdgeSatisfiesSensorContract is the H1-PERC-02 acceptance test: the edge,
// presented through EdgeSensor, satisfies the reusable Sensor contract.
func TestEdgeSatisfiesSensorContract(t *testing.T) {
	cfg := config.Default()
	e, err := New(cfg, alert.Discard)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	es := NewSensor(e, 8)
	if err := sensor.CheckContract(es); err != nil {
		t.Fatalf("edge sensor failed contract: %v", err)
	}
	if es.Describe().Trust != sensor.TrustFirstParty {
		t.Fatalf("edge should be first-party trust, got %s", es.Describe().Trust)
	}
}

// TestEdgeSensorTapNoBehaviourChange: wiring the EdgeSensor as an additional sink
// taps the same detections the user's sink sees — the edge still emits exactly
// as before, and Collect lifts them into normalized SecurityEvents.
func TestEdgeSensorTapNoBehaviourChange(t *testing.T) {
	cfg := config.Default()
	cfg.Decoys.Paths = []string{"/.env"}

	var user countSink
	es := NewSensor(nil, 16)
	// user sink + edge-sensor tap, fanned out; edge logic is untouched.
	e, err := New(cfg, alert.MultiSink{&user, es})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	es.eng = e // attach for health/mode after construction

	// Hit a decoy — the edge emits a decoy_hit to its sink fan-out.
	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	if user.n == 0 {
		t.Fatal("user sink saw no event — edge behaviour changed")
	}
	events, err := es.Collect()
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(events) != user.n {
		t.Fatalf("edge sensor tapped %d events, user sink saw %d", len(events), user.n)
	}
	var sawDecoy bool
	for _, se := range events {
		if se.Kind == event.KindDecoyHit {
			sawDecoy = true
			if se.Provenance.Sensor != "edge" {
				t.Fatalf("expected edge provenance, got %q", se.Provenance.Sensor)
			}
		}
	}
	if !sawDecoy {
		t.Fatal("decoy hit not tapped as a SecurityEvent")
	}
}

// TestEdgeSensorHealthReflectsDrops: a tiny ring that overflows reports Degraded
// with non-zero uncertainty — the edge never claims to have seen dropped events.
func TestEdgeSensorHealthReflectsDrops(t *testing.T) {
	cfg := config.Default()
	e, _ := New(cfg, alert.Discard)
	es := NewSensor(e, 2)
	for i := 0; i < 5; i++ {
		_ = es.Emit(event.New(event.KindProbe, event.SeverityLow, "1.2.3.4", "/x", "p"))
	}
	h := es.SensorHealth()
	if h.State != sensor.HealthDegraded || h.Uncertainty <= 0 {
		t.Fatalf("overflowing tap should be degraded with uncertainty>0, got %+v", h)
	}
	es.Stop()
	if es.SensorHealth().State != sensor.HealthDown {
		t.Fatal("stopped edge should report Down")
	}
}

type countSink struct{ n int }

func (c *countSink) Emit(event.Event) error { c.n++; return nil }
