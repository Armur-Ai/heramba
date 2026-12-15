package invariant

import (
	"testing"

	"github.com/Armur-Ai/heramba/internal/event"
)

// assertHolds / assertViolates are the holds+violates harness every library
// invariant test uses.
func assertHolds(t *testing.T, inv Invariant, s Subject) {
	t.Helper()
	if r := inv.Evaluate(s); r.Violated() {
		t.Errorf("%s: expected HOLDS for %s, violated: %s", inv.ID(), s.Ref(), r.Detail)
	}
}

func assertViolates(t *testing.T, inv Invariant, s Subject) {
	t.Helper()
	if r := inv.Evaluate(s); !r.Violated() {
		t.Errorf("%s: expected VIOLATES for %s, held", inv.ID(), s.Ref())
	}
}

func TestServiceAccountNotAdmin(t *testing.T) {
	inv := ServiceAccountNotAdmin()
	if inv.Category() != CategoryIdentity || inv.Severity() != event.SeverityHigh || inv.TargetKind() != KindServiceAccount {
		t.Fatalf("metadata mismatch: %+v", inv)
	}
	assertHolds(t, inv, Subject{Kind: KindServiceAccount, ID: "ci", Attrs: map[string]Attr{AttrRoles: {"deployer", "viewer"}}})
	assertHolds(t, inv, Subject{Kind: KindServiceAccount, ID: "noroles"}) // no roles => not an admin
	assertViolates(t, inv, Subject{Kind: KindServiceAccount, ID: "ci", Attrs: map[string]Attr{AttrRoles: {"deployer", "admin"}}})

	// custom admin role set
	custom := ServiceAccountNotAdmin("org:billing-admin")
	assertHolds(t, custom, Subject{Kind: KindServiceAccount, ID: "x", Attrs: map[string]Attr{AttrRoles: {"admin"}}}) // "admin" not forbidden here
	assertViolates(t, custom, Subject{Kind: KindServiceAccount, ID: "x", Attrs: map[string]Attr{AttrRoles: {"org:billing-admin"}}})
}

func TestStorageNotPublic(t *testing.T) {
	inv := StorageNotPublic()
	if inv.Category() != CategoryStorage || inv.TargetKind() != KindStorage {
		t.Fatalf("metadata mismatch: %+v", inv)
	}
	assertHolds(t, inv, Subject{Kind: KindStorage, ID: "b1", Attrs: map[string]Attr{AttrVisibility: {"private"}}})
	assertViolates(t, inv, Subject{Kind: KindStorage, ID: "b2", Attrs: map[string]Attr{AttrVisibility: {"public-read"}}})
	assertViolates(t, inv, Subject{Kind: KindStorage, ID: "b3", Attrs: map[string]Attr{AttrVisibility: {"allUsers"}}})
}
