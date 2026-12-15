package invariant

import "sort"

// Attr is an invariant subject's attribute value: an unordered set of strings.
// A scalar attribute (a single role, a visibility, a tenant) is just a
// one-element set. Representing every value as a set keeps the condition model
// small and total — equality, membership and containment are all set operations
// — and means an absent attribute and an empty attribute are the same thing: no
// values.
//
// An Attr is observed data. It is compared by the conditions; it is never
// parsed as policy or instructions (invariant 3).
type Attr []string

// Values returns the attribute's values de-duplicated and sorted, so evaluation
// and evidence detail are deterministic regardless of input order. It is a
// fresh slice; the receiver is not mutated.
func (a Attr) Values() []string {
	if len(a) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(a))
	out := make([]string, 0, len(a))
	for _, v := range a {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Empty reports whether the attribute carries no values.
func (a Attr) Empty() bool { return len(a) == 0 }

// Subject is the typed, read-only view of one element of the protected
// environment that an invariant evaluates: an infrastructure resource, an
// identity, a workload, an AI agent, a config object. It carries a kind (used
// to select which invariants apply), a stable ID (identity for evidence and
// exceptions), and a set of pre-collected attributes.
//
// A Subject holds facts, not conclusions. Nothing in it is interpreted as an
// instruction; the conditions only read and compare its attributes.
type Subject struct {
	// Kind is the class of thing this is: "service_account", "storage",
	// "workload", "service", "agent", "config", "resource". An invariant
	// targets one Kind and is only evaluated against subjects of that Kind.
	Kind string
	// ID is a stable, source-assigned identifier for the subject within its
	// kind (e.g. "iam/sa/ci-deployer", "bucket/customer-exports"). It is the
	// identity used in evidence and matched by exceptions.
	ID string
	// Attrs are the subject's observed attributes. Keys are stable attribute
	// names an invariant reads (e.g. "roles", "visibility", "images", "tools").
	Attrs map[string]Attr
}

// Ref is a subject's stable identity: its kind plus its ID.
type Ref struct {
	Kind string
	ID   string
}

// Ref returns the subject's stable identity.
func (s Subject) Ref() Ref { return Ref{Kind: s.Kind, ID: s.ID} }

// String renders a Ref as "kind/id" for logs and evidence detail.
func (r Ref) String() string { return r.Kind + "/" + r.ID }

// Attr returns the named attribute, or an empty Attr if absent. The two cases
// are deliberately indistinguishable: an invariant that requires a value within
// an approved set fails on a missing attribute exactly as it would on a value
// outside the set — fail closed, never silently pass (invariant 6).
func (s Subject) Attr(key string) Attr {
	if s.Attrs == nil {
		return nil
	}
	return s.Attrs[key]
}

// Has reports whether the subject carries at least one value for the attribute.
func (s Subject) Has(key string) bool { return !s.Attr(key).Empty() }
