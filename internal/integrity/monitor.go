package integrity

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Clock is the injectable time source. Production uses the real clock; tests
// inject a fake so evaluation is deterministic and needs no real timer.
type Clock interface{ Now() time.Time }

type realClock struct{}

func (realClock) Now() time.Time { return time.Now().UTC() }

// BudgetError is returned when an evaluation would exceed a configured cost
// bound. It is fail-honest: the subsystem refuses to do unbounded work and
// surfaces the limit as uncertainty rather than silently hashing a subset (which
// would make unread state look like "removed" drift).
type BudgetError struct {
	Kind  string // "entries" or "bytes"
	Limit int
	Got   int
}

func (e *BudgetError) Error() string {
	return fmt.Sprintf("integrity: evaluation exceeds %s budget: %d > %d", e.Kind, e.Got, e.Limit)
}

// Config configures a Monitor.
type Config struct {
	// Sources are the pluggable state sources to watch.
	Sources []StateSource
	// Authorizer classifies changes as authorised or drift. Nil means every
	// change is drift (the most conservative default).
	Authorizer ChangeAuthorizer
	// Signer seals baselines. Required.
	Signer *Signer
	// Emitter writes drift evidence. Nil disables emission (evaluate-only).
	Emitter *Emitter
	// Clock is the time source. Nil uses the real clock.
	Clock Clock
	// MaxEntries caps how many protected states one evaluation may cover; 0 is
	// unlimited. Exceeding it fails the evaluation with a BudgetError.
	MaxEntries int
	// MaxBytes caps the total content bytes one evaluation may hash; 0 is
	// unlimited.
	MaxBytes int
}

// Monitor owns a signed, versioned baseline and evaluates protected state
// against it, both on demand (event-triggered) and periodically. It is safe for
// concurrent use: the baseline can be read while an evaluation updates it.
type Monitor struct {
	cfg   Config
	clock Clock

	mu          sync.RWMutex
	baseline    Manifest
	nextVersion int
	reported    map[string]string // ref -> last-reported change signature (dedup)
}

// NewMonitor returns a Monitor with an empty, signed v0 baseline. Call Bootstrap
// to seal the first real baseline from the sources. A Signer is required.
func NewMonitor(cfg Config) (*Monitor, error) {
	if cfg.Signer == nil {
		return nil, ErrNoKey
	}
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	empty := Manifest{Schema: ManifestSchema, Version: 0, CreatedAt: cfg.Clock.Now().UTC()}
	signed, err := cfg.Signer.Sign(empty)
	if err != nil {
		return nil, err
	}
	return &Monitor{
		cfg:         cfg,
		clock:       cfg.Clock,
		baseline:    signed,
		nextVersion: 1,
		reported:    map[string]string{},
	}, nil
}

// Baseline returns a defensive copy of the current signed baseline, safe to read
// concurrently with evaluation.
func (m *Monitor) Baseline() Manifest {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneManifestInternal(m.baseline)
}

// Bootstrap snapshots every source and seals it as the first baseline, raising
// no evidence (there is nothing to compare against yet). It fails closed on a
// source error or a budget breach.
func (m *Monitor) Bootstrap(ctx context.Context) error {
	states, err := m.snapshot(ctx)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	man, err := BuildManifest(m.nextVersion, m.clock.Now(), states)
	if err != nil {
		return err
	}
	signed, err := m.cfg.Signer.Sign(man)
	if err != nil {
		return err
	}
	m.baseline = signed
	m.nextVersion++
	m.reported = map[string]string{}
	return nil
}

// Check performs one event-triggered evaluation: snapshot the sources, classify
// against the current baseline, adopt the re-baseline for any authorised change,
// and emit evidence for new, un-deduplicated drift. The authoriser error (if
// any) is returned as uncertainty; the Evaluation is still populated with drift.
func (m *Monitor) Check(ctx context.Context) (Evaluation, error) {
	states, err := m.snapshot(ctx)
	if err != nil {
		return Evaluation{}, err
	}
	now := m.clock.Now()

	m.mu.RLock()
	baseline := m.baseline
	nextVersion := m.nextVersion
	m.mu.RUnlock()

	current, err := BuildManifest(baseline.Version, now, states)
	if err != nil {
		return Evaluation{}, err
	}
	ev, autherr := Evaluate(baseline, current, m.cfg.Authorizer, now, nextVersion)

	if ev.NextBaseline != nil {
		signed, serr := m.cfg.Signer.Sign(*ev.NextBaseline)
		if serr != nil {
			return ev, serr
		}
		m.mu.Lock()
		m.baseline = signed
		m.nextVersion = nextVersion + 1
		for _, d := range ev.Authorized {
			delete(m.reported, d.Ref().String())
		}
		m.mu.Unlock()
	}

	if m.cfg.Emitter != nil {
		if err := m.emitNewDrift(ev); err != nil {
			return ev, err
		}
	}
	return ev, autherr
}

// emitNewDrift emits only drift that has not already been reported at the same
// signature, so a periodic monitor does not re-alarm on unchanged drift.
func (m *Monitor) emitNewDrift(ev Evaluation) error {
	for _, c := range ev.Drift {
		key := c.Ref().String()
		sig := string(c.Type) + ":" + c.OldHash + ":" + c.NewHash
		m.mu.RLock()
		prev, seen := m.reported[key]
		m.mu.RUnlock()
		if seen && prev == sig {
			continue
		}
		if _, err := m.cfg.Emitter.EmitDrift(ev.BaseVersion, c, ev.At); err != nil {
			return err
		}
		m.mu.Lock()
		m.reported[key] = sig
		m.mu.Unlock()
	}
	return nil
}

// snapshot collects all sources under the configured cost budget.
func (m *Monitor) snapshot(ctx context.Context) ([]ProtectedState, error) {
	states, err := collectSnapshot(ctx, m.cfg.Sources)
	if err != nil {
		return nil, err
	}
	if m.cfg.MaxEntries > 0 && len(states) > m.cfg.MaxEntries {
		return nil, &BudgetError{Kind: "entries", Limit: m.cfg.MaxEntries, Got: len(states)}
	}
	if m.cfg.MaxBytes > 0 {
		total := 0
		for _, s := range states {
			total += len(s.Content)
		}
		if total > m.cfg.MaxBytes {
			return nil, &BudgetError{Kind: "bytes", Limit: m.cfg.MaxBytes, Got: total}
		}
	}
	return states, nil
}

func cloneManifestInternal(m Manifest) Manifest {
	c := m
	c.Entries = append([]Entry(nil), m.Entries...)
	return c
}
