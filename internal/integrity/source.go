package integrity

import (
	"context"
	"sort"
)

// StateSource is the pluggable seam that makes "what to watch" configurable. An
// implementation knows how to read the current snapshot of some protected state
// — a file, a k8s object, an IAM binding, an agent's tool allowlist — and
// returns it as ProtectedState values.
//
// Fail-closed contract: a source that cannot read its state MUST return an
// error. The subsystem surfaces that error as uncertainty and never treats a
// read failure as "no drift" (invariant 6). A source must not return
// attacker-influenced data as trusted: Content is always opaque bytes.
type StateSource interface {
	// Name identifies the source for provenance (it becomes the evidence
	// sensor-qualifier). It should be stable across restarts.
	Name() string
	// Snapshot reads the current protected state the source observes. The
	// returned slice may span more than one category. It must honour ctx
	// cancellation. An error means "could not read" — never "nothing changed".
	Snapshot(ctx context.Context) ([]ProtectedState, error)
}

// StaticSource is an in-memory StateSource over a fixed set of states. It is the
// building block for configuration-driven watching and the mock used in tests;
// production sources (file, k8s, IAM adapters) implement StateSource directly.
type StaticSource struct {
	name   string
	states []ProtectedState
	// err, when non-nil, is returned by Snapshot to exercise the fail-closed
	// path (a source that cannot read its backing store).
	err error
}

// NewStaticSource returns a StaticSource named name over a defensive copy of
// states.
func NewStaticSource(name string, states ...ProtectedState) *StaticSource {
	cp := make([]ProtectedState, len(states))
	copy(cp, states)
	return &StaticSource{name: name, states: cp}
}

// Name reports the source name.
func (s *StaticSource) Name() string { return s.name }

// Set replaces the source's states with a defensive copy of the given ones,
// modelling an out-of-band or authorised change between snapshots.
func (s *StaticSource) Set(states ...ProtectedState) {
	cp := make([]ProtectedState, len(states))
	copy(cp, states)
	s.states = cp
}

// Fail makes the next Snapshot return err, modelling a source that cannot read
// its backing store. A nil err restores normal operation.
func (s *StaticSource) Fail(err error) { s.err = err }

// Snapshot returns a defensive copy of the current states, or the configured
// error.
func (s *StaticSource) Snapshot(ctx context.Context) ([]ProtectedState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.err != nil {
		return nil, s.err
	}
	out := make([]ProtectedState, len(s.states))
	copy(out, s.states)
	return out, nil
}

// collectSnapshot reads every source, concatenates their states, and returns
// them sorted by Ref for deterministic downstream processing. It is fail-closed:
// the first source error aborts with that error and no partial result, because a
// partial snapshot would make unread state look like "removed" drift.
func collectSnapshot(ctx context.Context, sources []StateSource) ([]ProtectedState, error) {
	var all []ProtectedState
	for _, src := range sources {
		states, err := src.Snapshot(ctx)
		if err != nil {
			return nil, &SourceError{Source: src.Name(), Err: err}
		}
		all = append(all, states...)
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Category != all[j].Category {
			return all[i].Category < all[j].Category
		}
		return all[i].Key < all[j].Key
	})
	return all, nil
}

// SourceError names the source whose read failed, so the fail-closed path can
// be surfaced as uncertainty attributed to a specific source.
type SourceError struct {
	Source string
	Err    error
}

func (e *SourceError) Error() string {
	return "integrity: source " + e.Source + ": " + e.Err.Error()
}

func (e *SourceError) Unwrap() error { return e.Err }
