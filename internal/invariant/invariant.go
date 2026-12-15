package invariant

import (
	"errors"
	"fmt"

	"github.com/Armur-Ai/heramba/internal/event"
)

// ErrInvalidInvariant is the sentinel wrapped by every invariant-construction
// validation failure, so callers can match with errors.Is.
var ErrInvalidInvariant = errors.New("invariant: invalid definition")

func invalidInvariant(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidInvariant, fmt.Sprintf(format, args...))
}

// Invariant is a named property that must hold for a class of subject in a
// protected environment, expressed as a deterministic Condition. It is the core
// unit of the framework: a registry holds many, an evaluator runs them, and a
// violation becomes evidence.
//
// An Invariant is immutable once built and carries no mutable state, so one
// definition is safe to evaluate concurrently against many subjects.
type Invariant struct {
	id          string
	name        string
	description string
	category    Category
	targetKind  string
	severity    event.Severity
	cond        Condition
}

// New builds and validates an invariant. targetKind names the Subject.Kind this
// invariant applies to; it is only ever evaluated against subjects of that
// kind. A nil condition, empty id/name/targetKind, or unknown category is
// rejected — an invariant that cannot be evaluated must not exist silently.
func New(id, name string, category Category, targetKind string, severity event.Severity, cond Condition) (Invariant, error) {
	if id == "" {
		return Invariant{}, invalidInvariant("missing id")
	}
	if name == "" {
		return Invariant{}, invalidInvariant("invariant %q missing name", id)
	}
	if !category.Valid() {
		return Invariant{}, invalidInvariant("invariant %q unknown category %q", id, category)
	}
	if targetKind == "" {
		return Invariant{}, invalidInvariant("invariant %q missing target kind", id)
	}
	if cond == nil {
		return Invariant{}, invalidInvariant("invariant %q has nil condition", id)
	}
	return Invariant{
		id:         id,
		name:       name,
		category:   category,
		targetKind: targetKind,
		severity:   severity,
		cond:       cond,
	}, nil
}

// MustNew is New that panics on an invalid definition. It is for package-level
// library constructors whose arguments are compile-time constants, where a
// validation failure is a programming error, never runtime data.
func MustNew(id, name string, category Category, targetKind string, severity event.Severity, cond Condition) Invariant {
	inv, err := New(id, name, category, targetKind, severity, cond)
	if err != nil {
		panic(err)
	}
	return inv
}

// WithDescription returns a copy of the invariant carrying an operator-facing
// description. It is static documentation, never derived from subject data.
func (inv Invariant) WithDescription(d string) Invariant {
	inv.description = d
	return inv
}

// ID returns the invariant's stable identifier.
func (inv Invariant) ID() string { return inv.id }

// Name returns the invariant's human-readable name.
func (inv Invariant) Name() string { return inv.name }

// Description returns the invariant's operator-facing description, if any.
func (inv Invariant) Description() string { return inv.description }

// Category returns the invariant's domain category.
func (inv Invariant) Category() Category { return inv.category }

// TargetKind returns the Subject.Kind this invariant applies to.
func (inv Invariant) TargetKind() string { return inv.targetKind }

// Severity returns the urgency stamped on a violation. It is a fixed
// prioritisation, never a claim about cause.
func (inv Invariant) Severity() event.Severity { return inv.severity }

// Condition returns the invariant's predicate. Exposed so a UI can render the
// rule; the returned Condition is read-only by contract.
func (inv Invariant) Condition() Condition { return inv.cond }

// AppliesTo reports whether the invariant targets the subject's kind. An
// invariant is only meaningful against subjects of its target kind.
func (inv Invariant) AppliesTo(s Subject) bool { return s.Kind == inv.targetKind }

// Result is the deterministic outcome of evaluating one invariant against one
// subject: whether the property held, and a static explanation of why. It
// carries no time, no remediation state and no exception decision — those are
// applied by the evaluator layer. Evaluate is a pure function of the invariant
// and the subject.
type Result struct {
	InvariantID string
	Name        string
	Category    Category
	Severity    event.Severity
	Subject     Ref
	// Holds is true when the property still holds for the subject.
	Holds bool
	// Detail is the condition's deterministic explanation.
	Detail string
}

// Violated reports whether the invariant does not hold for the subject.
func (r Result) Violated() bool { return !r.Holds }

// Evaluate runs the invariant's condition against the subject and returns a
// Result. It is deterministic and side-effect-free. It does not check
// AppliesTo: the caller selects applicable invariants (an evaluator will), so
// Evaluate can also be used directly in a test against any subject.
func (inv Invariant) Evaluate(s Subject) Result {
	o := inv.cond.Eval(s)
	return Result{
		InvariantID: inv.id,
		Name:        inv.name,
		Category:    inv.category,
		Severity:    inv.severity,
		Subject:     s.Ref(),
		Holds:       o.Holds,
		Detail:      o.Detail,
	}
}
