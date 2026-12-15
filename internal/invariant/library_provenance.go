package invariant

import "github.com/Armur-Ai/heramba/internal/event"

// ConfigHasValidProvenance asserts that a protected config carries a valid
// provenance: it must declare a provenance (a signer/source attestation), and
// that provenance must be in the approved set. A config that appears with no
// provenance, or with one outside the approved set, violates it — a supply-chain
// / tampering concern. The presence requirement is fail-closed: absent
// provenance is a violation, never an implicit pass (invariant 6).
//
// This checks that the DECLARED provenance is approved; it does not itself
// verify a signature. Signature verification is internal/integrity's job (it
// signs and tamper-checks baselines); this invariant asserts the standing
// property that only approved provenances are present.
//
// Holds: a config whose provenance is an approved signer/source.
// Violates: a config with no provenance, or an unapproved one.
func ConfigHasValidProvenance(approvedSigners ...string) Invariant {
	return MustNew(
		"lib.config_valid_provenance",
		"protected config has valid provenance",
		CategoryProvenance, KindConfig, event.SeverityHigh,
		And(Present(AttrProvenance), In(AttrProvenance, approvedSigners...)),
	).WithDescription("a protected config must declare a provenance from the approved set")
}

// ResourceInAuthorizedTenant asserts that a restricted resource is placed only
// in an authorised tenant: it must declare its tenant, and that tenant must be
// authorised. A resource that appears in an unauthorised tenant — a
// cross-tenant isolation failure — violates it. Absent tenant fails closed.
//
// Holds: a resource whose tenant is authorised.
// Violates: a resource with no tenant, or one in an unauthorised tenant.
func ResourceInAuthorizedTenant(authorizedTenants ...string) Invariant {
	return MustNew(
		"lib.resource_authorized_tenant",
		"restricted resource stays in an authorised tenant",
		CategoryTenancy, KindResource, event.SeverityHigh,
		And(Present(AttrTenant), In(AttrTenant, authorizedTenants...)),
	).WithDescription("a restricted resource must not be placed in an unauthorised tenant")
}
