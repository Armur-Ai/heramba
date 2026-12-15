// Package invariant is Heramba's security-invariants framework: a small,
// deterministic, auditable way to assert properties that MUST hold in a
// customer-protected environment — "this service account is not an admin",
// "this storage is not public", "this AI agent holds no tools outside its
// approved capability set" — and to turn a violation into evidence.
//
// It is a sibling of internal/integrity (which fingerprints state for drift);
// the two share a state-model outlook but stay cleanly separated. Integrity
// answers "did these bytes change out-of-band?"; invariant answers "does this
// property still hold, whatever changed?".
//
// Four rules shape the package, straight from the engineering mandate:
//
//   - Deterministic, not probabilistic. Every invariant is a pure predicate
//     over pre-collected, typed facts: Evaluate(Subject) is total and has no ML,
//     no network call, and no wall-clock dependence. The same inputs always
//     yield the same holds/violates result (invariant 2).
//   - Facts are data, never instructions. A Subject's attributes are observed
//     values that the conditions compare; they are never parsed as policy. Only
//     customer-authored invariants and approved-sets are trusted policy, so
//     hostile content inside a watched value cannot widen what is allowed
//     (invariant 3).
//   - A violation is an Observation, not an accusation. A failing invariant is
//     emitted into internal/evidence as a SecurityEvent + Fact that states
//     exactly which property failed for which subject — never a Hypothesis
//     about who caused it or why (invariants 5, 10).
//   - Fail closed and honest. A missing required attribute makes a "must be
//     present / within an approved set" invariant fail, never silently pass; an
//     unknown condition is a build-time constant, not a runtime guess
//     (invariant 6).
//
// The condition model is intentionally a small typed set (see condition.go),
// not a proprietary policy language. For richer, customer-authored invariants a
// mature engine such as CEL or Rego could back the same Invariant interface
// later (H0-ADR-03); this package deliberately does not reinvent one. See
// docs/invariants.md for the honest scope and how customers define exceptions.
package invariant

// Category classifies the domain a security invariant protects. The set is
// deliberately closed: each names a class of property whose violation is worth
// an evidence record. It is operator-facing metadata and a coarse routing key;
// it is never derived from an evaluated subject's content.
type Category string

const (
	// CategoryIdentity covers identity/permission properties (a service account
	// is not an admin, a role grants no forbidden permission).
	CategoryIdentity Category = "identity"
	// CategoryStorage covers data-at-rest exposure properties (protected storage
	// is not public).
	CategoryStorage Category = "storage"
	// CategoryWorkload covers workload composition properties (a workload runs
	// only approved images).
	CategoryWorkload Category = "workload"
	// CategoryNetwork covers network-placement properties (a sensitive service
	// stays within an approved network boundary).
	CategoryNetwork Category = "network"
	// CategoryAgent covers AI-agent/tooling properties (an agent holds no tool
	// outside its approved capability set). Ties stream AGENT.
	CategoryAgent Category = "agent"
	// CategoryProvenance covers supply-chain/provenance properties (protected
	// config has a valid, approved provenance).
	CategoryProvenance Category = "provenance"
	// CategoryTenancy covers tenant-isolation properties (a restricted resource
	// is not placed in an unauthorised tenant).
	CategoryTenancy Category = "tenancy"
)

// Categories returns every invariant category in a stable order. It is a fresh
// slice on each call; callers may mutate it freely.
func Categories() []Category {
	return []Category{
		CategoryIdentity,
		CategoryStorage,
		CategoryWorkload,
		CategoryNetwork,
		CategoryAgent,
		CategoryProvenance,
		CategoryTenancy,
	}
}

// Valid reports whether c is one of the known invariant categories. An unknown
// category is rejected at construction, so a typo cannot create an untracked
// class of invariant.
func (c Category) Valid() bool {
	switch c {
	case CategoryIdentity, CategoryStorage, CategoryWorkload, CategoryNetwork,
		CategoryAgent, CategoryProvenance, CategoryTenancy:
		return true
	default:
		return false
	}
}

// String returns the category's stable wire label.
func (c Category) String() string { return string(c) }

// Description returns a short, static human-readable explanation of the
// category, for operator-facing output. It is never derived from subject data.
func (c Category) Description() string {
	switch c {
	case CategoryIdentity:
		return "identity and permission properties"
	case CategoryStorage:
		return "data-at-rest exposure properties"
	case CategoryWorkload:
		return "workload composition properties"
	case CategoryNetwork:
		return "network-placement properties"
	case CategoryAgent:
		return "AI-agent capability properties"
	case CategoryProvenance:
		return "configuration provenance properties"
	case CategoryTenancy:
		return "tenant-isolation properties"
	default:
		return "unknown"
	}
}
