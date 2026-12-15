package invariant

import "github.com/Armur-Ai/heramba/internal/event"

// This file and its siblings (library_*.go) are the built-in invariant library:
// concrete, tested invariants for the properties the mandate calls out
// (H4-INV-02). Each is a constructor that takes the customer's trusted policy
// (the approved / forbidden sets) and returns a ready Invariant. Customers wire
// the ones they need into a Registry; the approved-sets are the ONLY trusted
// policy input — a subject's observed attributes are compared against them,
// never allowed to widen them (invariant 3).

// Subject kinds the library invariants target. An invariant only evaluates
// subjects whose Kind matches.
const (
	KindServiceAccount = "service_account"
	KindStorage        = "storage"
	KindWorkload       = "workload"
	KindService        = "service"
	KindAgent          = "agent"
	KindConfig         = "config"
	KindResource       = "resource"
)

// Attribute keys the library invariants read from a Subject.
const (
	AttrRoles      = "roles"      // identity's effective roles/permissions
	AttrVisibility = "visibility" // storage exposure (e.g. "private", "public")
	AttrImages     = "images"     // container/workload image references
	AttrNetworks   = "networks"   // network boundaries a service sits in
	AttrTools      = "tools"      // tools/capabilities an agent holds
	AttrProvenance = "provenance" // signer/source that attests a config
	AttrTenant     = "tenant"     // tenant a resource is placed in
)

// DefaultAdminRoles is a sensible default set of role names that denote
// administrative privilege, used when ServiceAccountNotAdmin is called with no
// explicit set. Customers should override it with their own IAM role names.
func DefaultAdminRoles() []string {
	return []string{"admin", "owner", "root", "superuser", "cluster-admin"}
}

// DefaultPublicVisibilities is a sensible default set of visibility values that
// denote public exposure of storage, used when StorageNotPublic is called with
// no explicit set.
func DefaultPublicVisibilities() []string {
	return []string{"public", "public-read", "public-read-write", "anonymous", "allUsers", "all-users"}
}

// ServiceAccountNotAdmin asserts that a service account holds none of the
// forbidden administrative roles. A service account that acquires an admin role
// — a common privilege-escalation outcome — violates it. With no roles passed,
// DefaultAdminRoles is used.
//
// Holds: a service account with only non-admin roles (or none).
// Violates: a service account whose roles include a forbidden admin role.
func ServiceAccountNotAdmin(adminRoles ...string) Invariant {
	if len(adminRoles) == 0 {
		adminRoles = DefaultAdminRoles()
	}
	return MustNew(
		"lib.service_account_not_admin",
		"service account is not an admin",
		CategoryIdentity, KindServiceAccount, event.SeverityHigh,
		NotIn(AttrRoles, adminRoles...),
	).WithDescription("a service account must never hold an administrative role")
}

// StorageNotPublic asserts that protected storage is not publicly exposed: its
// visibility is none of the forbidden public values. With no values passed,
// DefaultPublicVisibilities is used.
//
// Holds: storage whose visibility is private/internal (or unset).
// Violates: storage whose visibility is a forbidden public value.
func StorageNotPublic(publicValues ...string) Invariant {
	if len(publicValues) == 0 {
		publicValues = DefaultPublicVisibilities()
	}
	return MustNew(
		"lib.storage_not_public",
		"protected storage is not public",
		CategoryStorage, KindStorage, event.SeverityHigh,
		NotIn(AttrVisibility, publicValues...),
	).WithDescription("storage marked protected must not be publicly accessible")
}
