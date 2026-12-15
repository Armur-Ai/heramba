package invariant

import "testing"

func TestConfigHasValidProvenance(t *testing.T) {
	inv := ConfigHasValidProvenance("ci-signer", "platform-signer")
	if inv.Category() != CategoryProvenance || inv.TargetKind() != KindConfig {
		t.Fatalf("metadata mismatch: %+v", inv)
	}
	assertHolds(t, inv, Subject{Kind: KindConfig, ID: "guardrail-policy", Attrs: map[string]Attr{
		AttrProvenance: {"ci-signer"}}})
	// unapproved provenance
	assertViolates(t, inv, Subject{Kind: KindConfig, ID: "guardrail-policy", Attrs: map[string]Attr{
		AttrProvenance: {"attacker-signer"}}})
	// no provenance fails closed
	assertViolates(t, inv, Subject{Kind: KindConfig, ID: "guardrail-policy"})
}

func TestResourceInAuthorizedTenant(t *testing.T) {
	inv := ResourceInAuthorizedTenant("tenant-a", "tenant-b")
	if inv.Category() != CategoryTenancy || inv.TargetKind() != KindResource {
		t.Fatalf("metadata mismatch: %+v", inv)
	}
	assertHolds(t, inv, Subject{Kind: KindResource, ID: "db/customer", Attrs: map[string]Attr{
		AttrTenant: {"tenant-a"}}})
	// placed in an unauthorised tenant
	assertViolates(t, inv, Subject{Kind: KindResource, ID: "db/customer", Attrs: map[string]Attr{
		AttrTenant: {"tenant-x"}}})
	// no tenant fails closed
	assertViolates(t, inv, Subject{Kind: KindResource, ID: "db/customer"})
}
