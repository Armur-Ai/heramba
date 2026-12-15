package invariant

import (
	"context"
	"time"
)

// SubjectProvider supplies the current subjects of the protected environment to
// evaluate on each periodic sweep. It is the pluggable, fail-closed "what to
// evaluate" seam: production wires a collector that reads inventory from cloud
// APIs, the agent control plane, etc.; tests supply a StaticProvider.
type SubjectProvider interface {
	// Subjects returns the current environment snapshot. An error is surfaced as
	// uncertainty by Run, never treated as "nothing to evaluate".
	Subjects(ctx context.Context) ([]Subject, error)
}

// StaticProvider is a fixed SubjectProvider for tests and simple deployments.
type StaticProvider struct{ States []Subject }

// Subjects returns a defensive copy of the fixed subjects.
func (p StaticProvider) Subjects(context.Context) ([]Subject, error) {
	return append([]Subject(nil), p.States...), nil
}

// Run drives periodic evaluation: once per value received on ticks, it fetches
// the current subjects from the provider and runs a full sweep, until ctx is
// cancelled or ticks is closed. The caller supplies the tick channel, so
// production passes a time.Ticker's channel while tests feed ticks explicitly —
// Run itself starts no real timer, keeping periodic behaviour testable without
// wall-clock waits.
//
// onResult, when non-nil, is called with each sweep's violations and its error.
// Run never stops on an error: invariant monitoring is resilient, so a transient
// provider or emission failure is reported and the loop continues. A provider
// error yields a nil-violations, non-nil-error callback (fail honest — the sweep
// could not run, which is uncertainty, not "all clear").
func (e *Evaluator) Run(ctx context.Context, ticks <-chan time.Time, onResult func([]Violation, error)) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-ticks:
			if !ok {
				return nil
			}
			subjects, err := e.cfg.providerSubjects(ctx)
			if err != nil {
				if onResult != nil {
					onResult(nil, err)
				}
				continue
			}
			vs, err := e.CheckAll(subjects)
			if onResult != nil {
				onResult(vs, err)
			}
		}
	}
}

// Provider is the SubjectProvider used by Run. Set it on Config to enable
// periodic evaluation.
func (c Config) providerSubjects(ctx context.Context) ([]Subject, error) {
	if c.Provider == nil {
		return nil, invalidInvariant("periodic Run requires a SubjectProvider")
	}
	return c.Provider.Subjects(ctx)
}
