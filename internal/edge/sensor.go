package edge

import (
	"sync"
	"time"

	"github.com/Armur-Ai/heramba/internal/alert"
	"github.com/Armur-Ai/heramba/internal/config"
	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/evidence/sensor"
)

// EdgeSensor presents the HTTP reverse-proxy edge as a first-class perception
// sensor.Sensor (H1-PERC-02), so the flagship perception source plugs into the
// same multi-sensor ingestion, health, and correlation machinery as every other
// collector — with no change to the edge's proxying or detection behaviour.
//
// The edge is push-based: it emits event.Event to its alert.Sink on every
// detection. EdgeSensor is itself an alert.Sink, so an operator wires it in
// purely additively — alert.MultiSink{userSink, edgeSensor} — and it taps the
// same event stream into a bounded ring. Collect drains that ring as normalized
// evidence.SecurityEvents. Because it only observes the existing event stream,
// installing it changes nothing about how the edge serves traffic.
//
// Telemetry-loss honesty (H1-PERC-05): if detections arrive faster than Collect
// drains them, the ring overflows and the drops are counted; the sensor then
// reports Degraded with uncertainty proportional to the loss rather than
// pretending every detection was seen.
type EdgeSensor struct {
	mu      sync.Mutex
	eng     *Engine
	buf     []event.Event
	cap     int
	dropped int // detections lost to ring overflow since construction
	last    time.Time
	stopped bool
}

// NewSensor builds an EdgeSensor over an engine with a bounded tap buffer
// (bufSize<=0 => 1024). The returned value is both an alert.Sink (install it in
// the engine's sink fan-out) and a sensor.Sensor (register it with a Pipeline).
func NewSensor(e *Engine, bufSize int) *EdgeSensor {
	if bufSize <= 0 {
		bufSize = 1024
	}
	return &EdgeSensor{eng: e, cap: bufSize}
}

// Compile-time proof that the edge satisfies the perception contracts.
var (
	_ alert.Sink    = (*EdgeSensor)(nil)
	_ sensor.Sensor = (*EdgeSensor)(nil)
)

// Emit taps a detection into the bounded ring (alert.Sink). It never blocks and
// never returns an error, so it cannot affect the edge's hot path; on overflow
// it drops the oldest buffered detection and counts the loss.
func (s *EdgeSensor) Emit(e event.Event) error {
	s.mu.Lock()
	if len(s.buf) >= s.cap {
		s.buf = s.buf[1:]
		s.dropped++
	}
	s.buf = append(s.buf, e)
	s.last = timeNow()
	s.mu.Unlock()
	return nil
}

// Name is the sensor's stable ID (matches Describe().ID).
func (s *EdgeSensor) Name() string { return "edge" }

// Describe returns the edge's capability manifest. The edge is a first-party,
// operator-controlled collector; it observes request/response metadata, so its
// data sensitivity is Confidential and it runs metadata-only by default.
func (s *EdgeSensor) Describe() sensor.Descriptor {
	d := sensor.Descriptor{
		ID:          "edge",
		Description: "HTTP reverse-proxy / sidecar edge: classifier + deception surface",
		SupportedKinds: []event.Kind{
			event.KindDecoyHit,
			event.KindCanaryTriggered,
			event.KindAgenticTraffic,
			event.KindRateLimited,
			event.KindEgressBlocked,
			event.KindCounterDeployed,
			event.KindProbe,
		},
		Trust:               sensor.TrustFirstParty,
		RequiredPermissions: []string{"net:listen", "proxy:upstream"},
		DataSensitivity:     sensor.DataConfidential,
		// Detection volume tracks attack/scan activity, not steady traffic, so the
		// edge is bursty: no typical-rate baseline against which silence is "loss".
		Throughput: sensor.Throughput{},
		ConfigRequirements: []sensor.ConfigRequirement{
			{Key: "mode", Required: false, Description: "observe (default) or protect"},
			{Key: "upstream", Required: false, Description: "reverse-proxy target; empty => honeypot-only"},
		},
	}
	return d
}

// SensorHealth reports the edge's perception health. A stopped edge is Down. A
// running edge is Healthy unless the tap has dropped detections to overflow, in
// which case it is Degraded with uncertainty proportional to the loss — the edge
// never claims to have seen detections it dropped.
func (s *EdgeSensor) SensorHealth() sensor.SensorHealth {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.eng == nil {
		return sensor.SensorHealth{State: sensor.HealthDown, Reason: "edge not running", LastObserved: s.last, Uncertainty: 1}
	}
	if s.dropped > 0 {
		// Loss fraction over the current window (buffered + dropped).
		total := s.dropped + len(s.buf)
		u := float64(s.dropped) / float64(total)
		if u <= 0 {
			u = 0.01
		}
		if u > 1 {
			u = 1
		}
		return sensor.SensorHealth{State: sensor.HealthDegraded, Reason: "detection tap overflow (analytics shed load)", LastObserved: s.last, Uncertainty: u}
	}
	return sensor.SensorHealth{State: sensor.HealthHealthy, LastObserved: s.last, Uncertainty: 0}
}

// Collect drains the tapped detections, lifting each flat event.Event into a
// normalized evidence.SecurityEvent with edge provenance.
func (s *EdgeSensor) Collect() ([]evidence.SecurityEvent, error) {
	s.mu.Lock()
	batch := s.buf
	s.buf = nil
	s.dropped = 0
	s.mu.Unlock()
	out := make([]evidence.SecurityEvent, 0, len(batch))
	for _, e := range batch {
		out = append(out, evidence.FromDetection(e, "edge", ""))
	}
	return out, nil
}

// Stop marks the edge sensor as no longer running, so its health reports Down
// (missing telemetry ≠ safe). It does not affect the underlying engine.
func (s *EdgeSensor) Stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
}

// Mode reports the edge's current posture for capability discovery, reading the
// live engine state (observe/protect). It is informational only.
func (s *EdgeSensor) Mode() config.Mode {
	if s.eng == nil {
		return config.ModeObserve
	}
	if st := s.eng.state(); st != nil {
		return st.cfg.Mode
	}
	return config.ModeObserve
}

// timeNow is overridable in tests.
var timeNow = func() time.Time { return time.Now().UTC() }
