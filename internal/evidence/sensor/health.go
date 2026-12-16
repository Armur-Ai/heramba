package sensor

import "time"

// HealthState is a sensor's coarse operational state. The zero value is
// HealthHealthy only for a sensor that is actively collecting; a sensor that has
// never reported is HealthUnknown, which is explicitly *not* treated as safe.
type HealthState int

const (
	HealthHealthy  HealthState = iota // collecting normally
	HealthDegraded                    // partial loss / elevated errors / stale
	HealthDown                        // not collecting at all
	HealthUnknown                     // never reported — uncertain, never "safe"
)

func (s HealthState) String() string {
	switch s {
	case HealthHealthy:
		return "healthy"
	case HealthDegraded:
		return "degraded"
	case HealthDown:
		return "down"
	case HealthUnknown:
		return "unknown"
	default:
		return "invalid"
	}
}

// Valid reports whether the state is a defined value.
func (s HealthState) Valid() bool { return s >= HealthHealthy && s <= HealthUnknown }

// SensorHealth is a sensor's self-reported operational status. Beyond a coarse
// state it carries an explicit Uncertainty contribution in [0,1] that flows into
// downstream evidence fusion. This is the structural encoding of invariant 6:
// when a sensor is degraded, silent, or unknown, the gap is surfaced as
// uncertainty, never swallowed as "nothing wrong".
type SensorHealth struct {
	State        HealthState `json:"state"`
	Reason       string      `json:"reason,omitempty"`
	LastObserved time.Time   `json:"last_observed,omitempty"` // last time any event was seen
	Uncertainty  float64     `json:"uncertainty"`             // [0,1]; healthy+active => 0
}

// Healthy is a convenience constructor for an actively-collecting sensor that
// just observed an event. It contributes no uncertainty.
func Healthy(lastObserved time.Time) SensorHealth {
	return SensorHealth{State: HealthHealthy, LastObserved: lastObserved, Uncertainty: 0}
}
