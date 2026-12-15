package invariant

import (
	"sync"
	"time"
)

// Clock is the injectable time source. Production uses the real clock; tests
// inject a fake so evaluation and exception-expiry are deterministic.
type Clock interface{ Now() time.Time }

type realClock struct{}

func (realClock) Now() time.Time { return time.Now().UTC() }

// Config configures an Evaluator.
type Config struct {
	// Registry holds the invariants to evaluate. Required.
	Registry *Registry
	// Exceptions are the customer-defined suppressions in force. Nil means none.
	Exceptions *ExceptionSet
	// Emitter writes violation evidence. Nil disables emission (evaluate-only).
	Emitter *Emitter
	// Provider supplies the environment snapshot for periodic Run. Nil disables
	// periodic evaluation (event-triggered CheckSubject still works).
	Provider SubjectProvider
	// Clock is the time source. Nil uses the real clock.
	Clock Clock
}

// Evaluator runs the registered invariants against subjects of the protected
// environment, applies customer-defined exceptions, and emits evidence for new,
// un-suppressed violations. It drives both event-triggered evaluation
// (CheckSubject, when one thing changes) and periodic/full-sweep evaluation
// (CheckAll and Run).
//
// It is safe for concurrent use. It keeps a small dedup memory so a periodic
// sweep does not re-alarm on a violation that is still present and unchanged; a
// violation whose detail changes, or that clears and recurs, alarms again.
type Evaluator struct {
	cfg   Config
	clock Clock

	mu       sync.Mutex
	reported map[string]string // invariant|subject -> last-emitted detail
}

// NewEvaluator builds an Evaluator. A nil Registry is rejected: an evaluator
// with nothing to evaluate is a configuration error, not a silent no-op.
func NewEvaluator(cfg Config) (*Evaluator, error) {
	if cfg.Registry == nil {
		return nil, invalidInvariant("evaluator requires a registry")
	}
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	return &Evaluator{
		cfg:      cfg,
		clock:    cfg.Clock,
		reported: map[string]string{},
	}, nil
}

func dedupKey(invariantID string, ref Ref) string {
	return invariantID + "\x00" + ref.String()
}

// CheckSubject performs one event-triggered evaluation of a single subject:
// every registered invariant that targets the subject's kind is evaluated, a
// matching customer-defined exception suppresses the alarm, and each new,
// un-suppressed violation is emitted as evidence. It returns every violation
// found (suppressed ones included, flagged, for audit). An invariant that holds
// clears any prior dedup memory for that (invariant, subject) pair, so a later
// recurrence alarms freshly.
//
// A non-nil error is an emission failure surfaced as uncertainty; the returned
// violations are still populated.
func (e *Evaluator) CheckSubject(s Subject) ([]Violation, error) {
	now := e.clock.Now()
	var out []Violation
	var emitErr error
	for _, inv := range e.cfg.Registry.Applicable(s) {
		res := inv.Evaluate(s)
		key := dedupKey(inv.ID(), s.Ref())
		if !res.Violated() {
			e.clear(key)
			continue
		}
		v := Violation{Result: res, At: now, Remediation: RemediationOpen}
		if exc, ok := e.cfg.Exceptions.Match(inv.ID(), s, now); ok {
			ex := exc
			v.Exception = &ex
			v.Remediation = RemediationSuppressed
			out = append(out, v)
			// A suppressed violation never alarms and never occupies dedup
			// memory, so lifting the exception later alarms immediately.
			e.clear(key)
			continue
		}
		out = append(out, v)
		if err := e.maybeEmit(key, v); err != nil && emitErr == nil {
			emitErr = err
		}
	}
	return out, emitErr
}

// CheckAll performs a full-sweep (periodic) evaluation over many subjects,
// concatenating the per-subject results. The dedup memory spans the sweep and
// subsequent sweeps, so an unchanged violation is emitted once, not every tick.
func (e *Evaluator) CheckAll(subjects []Subject) ([]Violation, error) {
	var out []Violation
	var firstErr error
	for _, s := range subjects {
		vs, err := e.CheckSubject(s)
		out = append(out, vs...)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return out, firstErr
}

// maybeEmit emits a violation unless it has already been emitted with the same
// detail, then records it. Emission is skipped entirely when no emitter is
// configured (evaluate-only mode).
func (e *Evaluator) maybeEmit(key string, v Violation) error {
	e.mu.Lock()
	prev, seen := e.reported[key]
	e.mu.Unlock()
	if seen && prev == v.Detail {
		return nil
	}
	if e.cfg.Emitter != nil {
		if _, err := e.cfg.Emitter.EmitViolation(v); err != nil {
			return err
		}
	}
	e.mu.Lock()
	e.reported[key] = v.Detail
	e.mu.Unlock()
	return nil
}

func (e *Evaluator) clear(key string) {
	e.mu.Lock()
	delete(e.reported, key)
	e.mu.Unlock()
}
