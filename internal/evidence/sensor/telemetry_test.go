package sensor

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// TestDeriveHealthMissingTelemetryNotSafe is the core H1-PERC-05 guarantee: a
// sensor that is expected to produce events but has gone silent is NOT healthy
// and surfaces rising uncertainty — missing telemetry is never "safe".
func TestDeriveHealthMissingTelemetryNotSafe(t *testing.T) {
	expected := Throughput{TypicalPerSec: 10}
	base := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	maxSilence := time.Minute

	// Fresh data -> healthy, zero uncertainty.
	h := DeriveHealth(base, base.Add(-10*time.Second), expected, maxSilence, true)
	if h.State != HealthHealthy || h.Uncertainty != 0 {
		t.Fatalf("recent sensor should be healthy/0, got %+v", h)
	}

	// Stale within the degraded band -> degraded, uncertainty in (0,1).
	h = DeriveHealth(base, base.Add(-90*time.Second), expected, maxSilence, true)
	if h.State != HealthDegraded || !(h.Uncertainty > 0 && h.Uncertainty < 1) {
		t.Fatalf("stale sensor should be degraded with partial uncertainty, got %+v", h)
	}

	// Silent well past tolerance -> down, full uncertainty.
	h = DeriveHealth(base, base.Add(-10*time.Minute), expected, maxSilence, true)
	if h.State != HealthDown || h.Uncertainty != 1 {
		t.Fatalf("long-silent sensor should be down/1, got %+v", h)
	}

	// Not collecting at all -> down, full uncertainty.
	h = DeriveHealth(base, base, expected, maxSilence, false)
	if h.State != HealthDown || h.Uncertainty != 1 {
		t.Fatalf("stopped sensor should be down/1, got %+v", h)
	}

	// Expected data but none ever observed -> unknown, full uncertainty.
	h = DeriveHealth(base, time.Time{}, expected, maxSilence, true)
	if h.State != HealthUnknown || h.Uncertainty != 1 {
		t.Fatalf("never-observed expected sensor should be unknown/1, got %+v", h)
	}
}

// TestAggregateUncertaintyBlindEngine: with no sensors the engine is maximally
// uncertain, and a single down sensor pushes the aggregate up — the fusion layer
// cannot mistake silence for safety.
func TestAggregateUncertainty(t *testing.T) {
	if u := AggregateUncertainty(); u != 1 {
		t.Fatalf("no sensors should be fully uncertain, got %v", u)
	}
	// Two healthy + one down: aggregate must reflect the down sensor.
	u := AggregateUncertainty(
		SensorHealth{State: HealthHealthy, Uncertainty: 0},
		SensorHealth{State: HealthHealthy, Uncertainty: 0},
		SensorHealth{State: HealthDown, Uncertainty: 1},
	)
	if u != 1 {
		t.Fatalf("a fully-down sensor should drive aggregate to 1, got %v", u)
	}
	// Two partially-degraded sensors combine above either alone but stay bounded.
	u = AggregateUncertainty(
		SensorHealth{State: HealthDegraded, Uncertainty: 0.3},
		SensorHealth{State: HealthDegraded, Uncertainty: 0.3},
	)
	if !(u > 0.3 && u < 1) {
		t.Fatalf("two 0.3 sensors should combine to (0.3,1), got %v", u)
	}
}

// degradingSensor reports a configurable health; used to test the snapshot.
type degradingSensor struct {
	id string
	h  SensorHealth
}

func (d *degradingSensor) Name() string                               { return d.id }
func (d *degradingSensor) Describe() Descriptor                       { return Descriptor{ID: d.id} }
func (d *degradingSensor) SensorHealth() SensorHealth                 { return d.h }
func (d *degradingSensor) Collect() ([]evidence.SecurityEvent, error) { return nil, nil }

// TestPipelineTelemetrySnapshot: a registered sensor's degradation shows up in
// the pipeline-wide snapshot with the aggregate uncertainty and a degraded flag.
func TestPipelineTelemetrySnapshot(t *testing.T) {
	store := evidence.NewStore()
	p := NewPipeline(store)
	p.AddSensor(&degradingSensor{id: "edge", h: Healthy(time.Now())})
	p.AddSensor(&degradingSensor{id: "auth", h: SensorHealth{State: HealthDown, Uncertainty: 1, Reason: "offline"}})

	snap := p.Telemetry()
	if len(snap.Sensors) != 2 {
		t.Fatalf("expected 2 sensors in snapshot, got %d", len(snap.Sensors))
	}
	if !snap.Degraded {
		t.Fatal("snapshot should be flagged degraded when a sensor is down")
	}
	if snap.AggregateUncertain != 1 {
		t.Fatalf("down sensor should drive aggregate uncertainty to 1, got %v", snap.AggregateUncertain)
	}
	// name-sorted: auth before edge
	if snap.Sensors[0].Sensor != "auth" || snap.Sensors[1].Sensor != "edge" {
		t.Fatalf("snapshot not name-sorted: %+v", snap.Sensors)
	}
}
