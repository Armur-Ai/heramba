package bizlogic

import (
	"sync"

	"github.com/Armur-Ai/heramba/internal/event"
)

// EmitFunc is the sink a Monitor hands findings to, as data-plane events. It
// matches the shape of alert.Sink.Emit (and internal/intel.Ingestor.Emit), so a
// Monitor plugs straight into the live alert/intel pipeline. A sink error is
// returned to the caller but never stops detection.
type EmitFunc func(event.Event) error

// Monitor is the reusable wiring that makes bizlogic reachable from the runtime:
// it owns a sequence-aware Detector and, for every observed request, lifts each
// finding into an event and forwards it to the configured sink. It is safe for
// concurrent Observe calls — the embedded Detector keeps per-actor workflow
// state behind the Monitor's lock.
type Monitor struct {
	mu   sync.Mutex
	det  *Detector
	sink EmitFunc

	seen     int
	findings int
}

// NewMonitor builds a Monitor over a spec, forwarding findings to sink. A nil
// sink makes Observe detect-only (useful in tests); a nil spec is treated as an
// empty spec, so every request is an undocumented-surface probe.
func NewMonitor(spec *Spec, sink EmitFunc) *Monitor {
	if spec == nil {
		spec = &Spec{}
	}
	return &Monitor{det: NewDetector(spec), sink: sink}
}

// Observe feeds one request through the detector, emits an event for every
// finding, and returns the findings (so a caller can also act on them inline).
// It returns the first sink error encountered, after attempting every emit.
func (m *Monitor) Observe(r Request) ([]Finding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fs := m.det.Observe(r)
	m.seen++
	m.findings += len(fs)
	var firstErr error
	if m.sink != nil {
		for _, f := range fs {
			if err := m.sink(f.Event()); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return fs, firstErr
}

// Stats reports how many requests were observed and how many findings emitted.
func (m *Monitor) Stats() (requests, findings int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seen, m.findings
}
