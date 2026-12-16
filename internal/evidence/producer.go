package evidence

// Observed-fact vs inferred-conclusion separation at the type level (H1-EVT-03).
//
// The intelligence plane already distinguishes a Fact (a validated restatement
// of what a sensor literally saw) from a Hypothesis (a reversible inference). It
// did not previously stop a *producer* from routing an inference through a
// fact-shaped path. This file closes that at the type level so the separation is
// not a convention a caller can forget — it is a compile error.
//
// Two closed marker sets carry unexported methods, so no type outside this
// package can claim membership:
//
//   - ObservedClaim: a SecurityEvent or a Fact — directly witnessed.
//   - InferredClaim: a *Hypothesis — inferred, never proven.
//
// A Producer exposes exactly two emit paths. Observe accepts only ObservedClaims;
// Infer accepts only InferredClaims. Producer.Observe(someHypothesis) does not
// compile, which is precisely the invariant the roadmap asks for: a producer
// cannot emit a Hypothesis as a Fact.

// ObservedClaim is evidence that restates a direct observation.
type ObservedClaim interface{ isObserved() }

// InferredClaim is an inferred, reversible conclusion.
type InferredClaim interface{ isInferred() }

func (SecurityEvent) isObserved() {}
func (Fact) isObserved()          {}
func (*Hypothesis) isInferred()   {}

// Producer is the single, sensor-scoped entry point a component uses to emit
// evidence, with observation and inference kept on separate, type-safe paths.
type Producer struct {
	store  *Store
	sensor string
}

// NewProducer returns a producer that writes to store under the given sensor
// name. The sensor name is stamped onto any observed event that arrives without
// provenance, so an observation always carries an auditable origin.
func NewProducer(store *Store, sensor string) *Producer {
	return &Producer{store: store, sensor: sensor}
}

// Observe records a directly-witnessed claim. Its parameter type is
// ObservedClaim, so the compiler rejects any attempt to pass a *Hypothesis here.
func (p *Producer) Observe(c ObservedClaim) error {
	switch v := c.(type) {
	case SecurityEvent:
		if v.Provenance.Sensor == "" {
			v.Provenance.Sensor = p.sensor
		}
		return p.store.PutEvent(v)
	case Fact:
		return p.store.PutFact(v)
	default:
		// Unreachable for the closed set, but fail closed rather than silently.
		return invalid("producer %q: unknown observed-claim type %T", p.sensor, c)
	}
}

// Infer records an inferred conclusion. Its parameter type is InferredClaim, so
// the compiler rejects any attempt to pass a Fact or SecurityEvent here.
func (p *Producer) Infer(c InferredClaim) error {
	switch v := c.(type) {
	case *Hypothesis:
		return p.store.PutHypothesis(v)
	default:
		return invalid("producer %q: unknown inferred-claim type %T", p.sensor, c)
	}
}

// IsObserved reports whether a value is an observed claim. It backstops any
// dynamic (interface{}-typed) ingestion path — decoding, plugins — so inference
// cannot sneak through a fact path even where the static type is lost.
func IsObserved(v any) bool {
	_, ok := v.(ObservedClaim)
	return ok
}

// IsInferred reports whether a value is an inferred claim.
func IsInferred(v any) bool {
	_, ok := v.(InferredClaim)
	return ok
}
