package invariant

import (
	"sort"
	"strings"
)

// Condition is the deterministic predicate at the heart of every invariant. It
// reads a Subject's attributes and returns an Outcome: whether the property
// holds, plus a static, auditable explanation. Eval is total and pure — no
// network, no clock, no randomness — so an invariant's result is a function of
// its inputs alone (invariant 2).
//
// The implementations below are the entire condition vocabulary. It is a small
// typed set on purpose: membership (In), exclusion (NotIn), presence (Present)
// and the boolean combinators (And, Or, Not) express every invariant in this
// package without a proprietary policy language. A mature engine (CEL/Rego)
// could implement this same interface for customer-authored invariants later;
// see docs/invariants.md and H0-ADR-03.
type Condition interface {
	// Eval evaluates the condition against a subject.
	Eval(Subject) Outcome
	// String renders the condition for operator-facing output and debugging. It
	// is static structure over configured, trusted policy values — never the
	// subject's observed values.
	String() string
}

// Outcome is a condition's deterministic result: whether it held, and a short
// explanation of why. Detail is structured text over the subject's values; the
// values are quoted data, never interpreted.
type Outcome struct {
	Holds  bool
	Detail string
}

// setOf normalises a policy value list into a membership set. Policy values are
// trusted (customer-authored); duplicates and order do not matter.
func setOf(values []string) map[string]struct{} {
	m := make(map[string]struct{}, len(values))
	for _, v := range values {
		m[v] = struct{}{}
	}
	return m
}

func sortedUnique(values []string) []string {
	return Attr(values).Values()
}

func quoteList(values []string) string {
	if len(values) == 0 {
		return "{}"
	}
	return "{" + strings.Join(values, ", ") + "}"
}

// inCond holds when every value of the subject's attribute is a member of the
// approved set. An empty attribute holds vacuously (there is no out-of-set
// value); pair it with Present when the attribute itself is required. This one
// condition expresses both scalar membership ("tenant is one of the approved
// tenants") and set containment ("the tools are a subset of the approved set").
type inCond struct {
	key     string
	allowed []string
}

// In builds a condition that holds when all values of the named attribute are
// members of allowed.
func In(key string, allowed ...string) Condition {
	return inCond{key: key, allowed: sortedUnique(allowed)}
}

func (c inCond) Eval(s Subject) Outcome {
	set := setOf(c.allowed)
	var offending []string
	for _, v := range s.Attr(c.key).Values() {
		if _, ok := set[v]; !ok {
			offending = append(offending, v)
		}
	}
	if len(offending) == 0 {
		return Outcome{Holds: true, Detail: c.key + " " + quoteList(s.Attr(c.key).Values()) + " within approved " + quoteList(c.allowed)}
	}
	return Outcome{Holds: false, Detail: c.key + " has value(s) " + quoteList(offending) + " outside approved " + quoteList(c.allowed)}
}

func (c inCond) String() string { return c.key + " ⊆ " + quoteList(c.allowed) }

// notInCond holds when no value of the subject's attribute is a member of the
// forbidden set. An empty attribute holds vacuously (nothing forbidden is
// present) — "a workload with no roles is not an admin".
type notInCond struct {
	key       string
	forbidden []string
}

// NotIn builds a condition that holds when no value of the named attribute is a
// member of forbidden.
func NotIn(key string, forbidden ...string) Condition {
	return notInCond{key: key, forbidden: sortedUnique(forbidden)}
}

func (c notInCond) Eval(s Subject) Outcome {
	set := setOf(c.forbidden)
	var offending []string
	for _, v := range s.Attr(c.key).Values() {
		if _, ok := set[v]; ok {
			offending = append(offending, v)
		}
	}
	if len(offending) == 0 {
		return Outcome{Holds: true, Detail: c.key + " holds none of forbidden " + quoteList(c.forbidden)}
	}
	return Outcome{Holds: false, Detail: c.key + " holds forbidden value(s) " + quoteList(offending)}
}

func (c notInCond) String() string { return c.key + " ∩ " + quoteList(c.forbidden) + " = ∅" }

// presentCond holds when the subject carries at least one value for the named
// attribute. It exists so "must be within an approved set" invariants fail
// closed on a missing attribute: And(Present(k), In(k, …)).
type presentCond struct{ key string }

// Present builds a condition that holds when the named attribute has a value.
func Present(key string) Condition { return presentCond{key: key} }

func (c presentCond) Eval(s Subject) Outcome {
	if s.Has(c.key) {
		return Outcome{Holds: true, Detail: c.key + " is present"}
	}
	return Outcome{Holds: false, Detail: c.key + " is absent"}
}

func (c presentCond) String() string { return "present(" + c.key + ")" }

// andCond holds when every sub-condition holds. An empty And holds (vacuous
// truth). It short-circuits on the first failure for a crisp explanation.
type andCond struct{ conds []Condition }

// And builds a conjunction of conditions.
func And(conds ...Condition) Condition { return andCond{conds: conds} }

func (c andCond) Eval(s Subject) Outcome {
	for _, sub := range c.conds {
		o := sub.Eval(s)
		if !o.Holds {
			return Outcome{Holds: false, Detail: o.Detail}
		}
	}
	return Outcome{Holds: true, Detail: "all conditions hold"}
}

func (c andCond) String() string { return "(" + join(c.conds, " ∧ ") + ")" }

// orCond holds when at least one sub-condition holds. An empty Or fails (there
// is nothing that can hold), which is the fail-closed choice.
type orCond struct{ conds []Condition }

// Or builds a disjunction of conditions.
func Or(conds ...Condition) Condition { return orCond{conds: conds} }

func (c orCond) Eval(s Subject) Outcome {
	var details []string
	for _, sub := range c.conds {
		o := sub.Eval(s)
		if o.Holds {
			return Outcome{Holds: true, Detail: o.Detail}
		}
		details = append(details, o.Detail)
	}
	sort.Strings(details)
	return Outcome{Holds: false, Detail: "no alternative held: " + strings.Join(details, "; ")}
}

func (c orCond) String() string { return "(" + join(c.conds, " ∨ ") + ")" }

// notCond inverts a sub-condition.
type notCond struct{ cond Condition }

// Not builds the negation of a condition.
func Not(cond Condition) Condition { return notCond{cond: cond} }

func (c notCond) Eval(s Subject) Outcome {
	o := c.cond.Eval(s)
	if o.Holds {
		return Outcome{Holds: false, Detail: "negated condition held: " + o.Detail}
	}
	return Outcome{Holds: true, Detail: "negated condition failed as required: " + o.Detail}
}

func (c notCond) String() string { return "¬" + c.cond.String() }

func join(conds []Condition, sep string) string {
	parts := make([]string, len(conds))
	for i, c := range conds {
		parts[i] = c.String()
	}
	return strings.Join(parts, sep)
}
