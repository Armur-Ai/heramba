package sensor

import (
	"fmt"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
)

// This file generalises Heramba's perception layer (H1-PERC-01). Before it, the
// only perception source was the HTTP reverse-proxy edge. A Sensor is the
// reusable contract any perception source satisfies — an API-gateway log tap, an
// authentication system, a network sensor, or the edge itself — so new telemetry
// sources plug into the same ingestion, correlation, and health machinery.
//
// A Sensor does two things:
//
//   - It *describes its own capabilities* (Describe) as pure data — supported
//     event types, the trust the engine should place in it, the permissions it
//     needs, the sensitivity of the data it handles, its expected throughput, and
//     its configuration requirements. This manifest drives capability discovery,
//     config validation, and least-privilege review. Crucially, the manifest is a
//     *request*, not an authority: a sensor cannot promote its own trust level —
//     deployment config assigns trust (invariant: producers cannot self-assign
//     trusted identities, H1-EVT-06).
//
//   - It *produces normalized observations* (Collect, inherited from Collector),
//     already carrying provenance, in the one canonical evidence.SecurityEvent
//     vocabulary so every source correlates into a single incident timeline.
//
// Sensor embeds Collector, so every Sensor is also a Collector and plugs into the
// existing Pipeline unchanged; Describe/SensorHealth are the added capability and
// health surface.

// TrustLevel ranks how much weight the engine gives observations from a sensor.
// It is assigned by deployment configuration, never by the events a sensor
// emits: a low-trust sensor cannot elevate itself by claiming a high trust level
// in its own payloads.
type TrustLevel int

const (
	// TrustUntrusted is for external/community feeds (e.g. imported WAF or Sigma
	// detections). Their output is evidence only, heavily discounted, and never a
	// security boundary on its own.
	TrustUntrusted TrustLevel = iota
	// TrustCommunity is a shared but operator-vetted source.
	TrustCommunity
	// TrustThirdParty is an integrated vendor product under the operator's control.
	TrustThirdParty
	// TrustFirstParty is the operator's own infrastructure (API gateway, auth
	// system, Heramba's own edge) — the highest trust a sensor can be assigned.
	TrustFirstParty
)

func (t TrustLevel) String() string {
	switch t {
	case TrustUntrusted:
		return "untrusted"
	case TrustCommunity:
		return "community"
	case TrustThirdParty:
		return "third_party"
	case TrustFirstParty:
		return "first_party"
	default:
		return "unknown"
	}
}

// Valid reports whether the trust level is one of the defined values.
func (t TrustLevel) Valid() bool { return t >= TrustUntrusted && t <= TrustFirstParty }

// DataSensitivity declares the highest data classification a sensor may handle,
// so the engine can enforce metadata-only modes and redaction policy by
// capability rather than ad hoc (§6, §35).
type DataSensitivity int

const (
	DataPublic       DataSensitivity = iota // non-sensitive
	DataInternal                            // internal-only operational data
	DataConfidential                        // business-confidential
	DataRestricted                          // credentials / PII — metadata-only unless explicitly enabled
)

func (d DataSensitivity) String() string {
	switch d {
	case DataPublic:
		return "public"
	case DataInternal:
		return "internal"
	case DataConfidential:
		return "confidential"
	case DataRestricted:
		return "restricted"
	default:
		return "unknown"
	}
}

// Valid reports whether the sensitivity is a defined value.
func (d DataSensitivity) Valid() bool { return d >= DataPublic && d <= DataRestricted }

// Throughput is a sensor's expected event rate, used for capacity planning and
// backpressure sizing. A zero value means "unspecified / bursty".
type Throughput struct {
	TypicalPerSec float64 `json:"typical_per_sec"`
	PeakPerSec    float64 `json:"peak_per_sec"`
}

// Expected reports whether the sensor is expected to produce any events at all.
// A sensor that is expected to produce events but has gone silent is a
// telemetry-loss signal (DeriveHealth), not a clean "all safe".
func (t Throughput) Expected() bool { return t.TypicalPerSec > 0 || t.PeakPerSec > 0 }

// ConfigRequirement declares one configuration key a sensor needs, so config
// validation is capability-driven and a misconfigured sensor fails closed before
// it ever produces (mis)leading events.
type ConfigRequirement struct {
	Key         string `json:"key"`
	Required    bool   `json:"required"`
	Description string `json:"description,omitempty"`
}

// Descriptor is a sensor's self-declared capability manifest — pure data the
// engine uses for discovery, validation, least-privilege review, and routing.
type Descriptor struct {
	ID                  string              `json:"id"`
	Description         string              `json:"description,omitempty"`
	SupportedKinds      []event.Kind        `json:"supported_kinds"`
	Trust               TrustLevel          `json:"trust"`
	RequiredPermissions []string            `json:"required_permissions,omitempty"`
	DataSensitivity     DataSensitivity     `json:"data_sensitivity"`
	Throughput          Throughput          `json:"throughput"`
	ConfigRequirements  []ConfigRequirement `json:"config_requirements,omitempty"`
}

// Supports reports whether the sensor declares it can produce the given kind.
func (d Descriptor) Supports(k event.Kind) bool {
	for _, sk := range d.SupportedKinds {
		if sk == k {
			return true
		}
	}
	return false
}

// Sensor is a reusable perception source. It both describes its capabilities and
// produces normalized SecurityEvents. It embeds Collector so every Sensor plugs
// into the existing Pipeline unchanged (Describe().ID must equal Name()).
type Sensor interface {
	Collector // Name() + Collect() ([]evidence.SecurityEvent, error)
	// Describe returns the sensor's capability manifest.
	Describe() Descriptor
	// SensorHealth reports current operational status, surfacing degradation and
	// telemetry loss as uncertainty (invariant 6: missing telemetry ≠ safe).
	SensorHealth() SensorHealth
}

// CheckContract validates that a Sensor honours the framework's structural
// invariants. It is the reusable contract test every sensor (mock, edge, or any
// adapter) must pass. It returns a descriptive error on the first breach so the
// failing invariant is obvious.
func CheckContract(s Sensor) error {
	if s == nil {
		return fmt.Errorf("sensor contract: nil sensor")
	}
	d := s.Describe()
	if d.ID == "" {
		return fmt.Errorf("sensor contract: empty descriptor ID")
	}
	if s.Name() != d.ID {
		return fmt.Errorf("sensor contract: Name()=%q != Describe().ID=%q", s.Name(), d.ID)
	}
	if len(d.SupportedKinds) == 0 {
		return fmt.Errorf("sensor contract: %q declares no supported event kinds", d.ID)
	}
	for _, k := range d.SupportedKinds {
		if k == "" {
			return fmt.Errorf("sensor contract: %q declares an empty event kind", d.ID)
		}
	}
	if !d.Trust.Valid() {
		return fmt.Errorf("sensor contract: %q has invalid trust level %d", d.ID, d.Trust)
	}
	if !d.DataSensitivity.Valid() {
		return fmt.Errorf("sensor contract: %q has invalid data sensitivity %d", d.ID, d.DataSensitivity)
	}
	for _, p := range d.RequiredPermissions {
		if p == "" {
			return fmt.Errorf("sensor contract: %q declares an empty required permission", d.ID)
		}
	}
	for _, c := range d.ConfigRequirements {
		if c.Key == "" {
			return fmt.Errorf("sensor contract: %q declares a config requirement with no key", d.ID)
		}
	}
	h := s.SensorHealth()
	if h.Uncertainty < 0 || h.Uncertainty > 1 {
		return fmt.Errorf("sensor contract: %q health uncertainty %v out of [0,1]", d.ID, h.Uncertainty)
	}
	if !h.State.Valid() {
		return fmt.Errorf("sensor contract: %q has invalid health state %d", d.ID, h.State)
	}
	// Invariant 6, enforced structurally: a sensor that is not healthy must not
	// report zero uncertainty — missing/degraded telemetry is never "safe".
	if h.State != HealthHealthy && h.Uncertainty == 0 {
		return fmt.Errorf("sensor contract: %q is %s but reports zero uncertainty (missing telemetry ≠ safe)", d.ID, h.State)
	}
	return nil
}

// ValidateConfig checks a config map against a sensor's declared requirements.
// A missing required key is a hard error; this lets the engine fail a sensor
// closed at startup rather than discover the gap in production.
func ValidateConfig(d Descriptor, cfg map[string]string) error {
	for _, c := range d.ConfigRequirements {
		if !c.Required {
			continue
		}
		if v, ok := cfg[c.Key]; !ok || v == "" {
			return fmt.Errorf("sensor %q: missing required config %q (%s)", d.ID, c.Key, c.Description)
		}
	}
	return nil
}

// now is overridable in tests.
var now = func() time.Time { return time.Now().UTC() }
