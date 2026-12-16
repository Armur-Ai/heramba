package sensor

import (
	"sort"
	"time"
)

// Telemetry-loss & sensor-degradation visibility (H1-PERC-05).
//
// A silent sensor is the most dangerous failure mode in a defence platform: it
// looks exactly like "nothing is happening". Invariant 6 forbids treating
// missing telemetry as safe, so this file turns degradation and silence into an
// explicit, quantified *uncertainty* that flows into downstream fusion and is
// visible on the admin surface — never swallowed.

// DeriveHealth computes a SensorHealth from observed activity. It is the
// canonical staleness policy: a sensor that is expected to produce events but
// has gone quiet is progressively less trustworthy, and the uncertainty it
// contributes rises toward 1 — it is never silently assumed healthy.
//
//   - collecting=false            -> Down, uncertainty 1 (the sensor says so)
//   - expected data, none ever    -> Unknown, uncertainty 1
//   - silence <= maxSilence       -> Healthy, uncertainty 0
//   - maxSilence < silence <= 2x  -> Degraded, uncertainty ramps 0..1
//   - silence > 2*maxSilence      -> Down, uncertainty 1
//
// A sensor with no throughput expectation (bursty, no baseline) cannot be judged
// stale, so while collecting it stays Healthy; we simply have no basis to raise
// uncertainty from silence alone.
func DeriveHealth(nowT, lastObserved time.Time, expected Throughput, maxSilence time.Duration, collecting bool) SensorHealth {
	if !collecting {
		return SensorHealth{State: HealthDown, Reason: "sensor not collecting", LastObserved: lastObserved, Uncertainty: 1}
	}
	if !expected.Expected() {
		// No baseline to judge silence against; active and no error => healthy.
		return SensorHealth{State: HealthHealthy, LastObserved: lastObserved, Uncertainty: 0}
	}
	if lastObserved.IsZero() {
		return SensorHealth{State: HealthUnknown, Reason: "expected telemetry but none observed yet", Uncertainty: 1}
	}
	if maxSilence <= 0 {
		maxSilence = time.Minute
	}
	silence := nowT.Sub(lastObserved)
	switch {
	case silence <= maxSilence:
		return SensorHealth{State: HealthHealthy, LastObserved: lastObserved, Uncertainty: 0}
	case silence <= 2*maxSilence:
		u := float64(silence-maxSilence) / float64(maxSilence) // 0..1
		return SensorHealth{State: HealthDegraded, Reason: "telemetry stale", LastObserved: lastObserved, Uncertainty: clamp01(u)}
	default:
		return SensorHealth{State: HealthDown, Reason: "telemetry silent beyond tolerance", LastObserved: lastObserved, Uncertainty: 1}
	}
}

func clamp01(f float64) float64 {
	switch {
	case f < 0:
		return 0
	case f > 1:
		return 1
	default:
		return f
	}
}

// AggregateUncertainty combines per-sensor uncertainties with a noisy-OR so that
// several degraded sensors raise the aggregate while it stays bounded in [0,1].
// With no sensors at all the result is 1: a blind engine is maximally uncertain,
// never "all clear".
func AggregateUncertainty(healths ...SensorHealth) float64 {
	if len(healths) == 0 {
		return 1
	}
	prod := 1.0
	for _, h := range healths {
		prod *= 1 - clamp01(h.Uncertainty)
	}
	return clamp01(1 - prod)
}

// TelemetryEntry is one sensor's contribution to the telemetry snapshot.
type TelemetryEntry struct {
	Sensor string      `json:"sensor"`
	State  HealthState `json:"state"`
	StateS string      `json:"state_label"`
	Reason string      `json:"reason,omitempty"`
	// Uncertainty this sensor contributes to fusion.
	Uncertainty float64 `json:"uncertainty"`
}

// TelemetrySnapshot is the engine-wide perception-health view: every sensor's
// state plus the aggregate uncertainty the fusion layer must carry because of
// degraded or missing telemetry. Degraded reports whether any sensor is not
// fully healthy.
type TelemetrySnapshot struct {
	Sensors            []TelemetryEntry `json:"sensors"`
	AggregateUncertain float64          `json:"aggregate_uncertainty"`
	Degraded           bool             `json:"degraded"`
}

// SnapshotFrom builds a TelemetrySnapshot from a set of sensors by asking each
// for its current health. It sorts by sensor name for deterministic output.
func SnapshotFrom(sensors []Sensor) TelemetrySnapshot {
	var entries []TelemetryEntry
	var healths []SensorHealth
	degraded := false
	for _, s := range sensors {
		h := s.SensorHealth()
		healths = append(healths, h)
		if h.State != HealthHealthy {
			degraded = true
		}
		entries = append(entries, TelemetryEntry{
			Sensor:      s.Name(),
			State:       h.State,
			StateS:      h.State.String(),
			Reason:      h.Reason,
			Uncertainty: h.Uncertainty,
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Sensor < entries[j].Sensor })
	return TelemetrySnapshot{
		Sensors:            entries,
		AggregateUncertain: AggregateUncertainty(healths...),
		Degraded:           degraded,
	}
}
