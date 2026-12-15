package invariant

import (
	"errors"
	"testing"

	"github.com/Armur-Ai/heramba/internal/event"
)

func TestNewValidation(t *testing.T) {
	cond := NotIn("roles", "admin")
	cases := []struct {
		name            string
		id, iname, kind string
		cat             Category
		cond            Condition
	}{
		{"no id", "", "n", "sa", CategoryIdentity, cond},
		{"no name", "x", "", "sa", CategoryIdentity, cond},
		{"bad cat", "x", "n", "sa", Category("nope"), cond},
		{"no kind", "x", "n", "", CategoryIdentity, cond},
		{"nil cond", "x", "n", "sa", CategoryIdentity, nil},
	}
	for _, c := range cases {
		if _, err := New(c.id, c.iname, c.cat, c.kind, event.SeverityHigh, c.cond); err == nil {
			t.Errorf("%s: expected error", c.name)
		} else if !errors.Is(err, ErrInvalidInvariant) {
			t.Errorf("%s: error not ErrInvalidInvariant: %v", c.name, err)
		}
	}
	inv, err := New("ok", "ok name", CategoryIdentity, "service_account", event.SeverityHigh, cond)
	if err != nil {
		t.Fatalf("valid New errored: %v", err)
	}
	if inv.ID() != "ok" || inv.Name() != "ok name" || inv.Category() != CategoryIdentity ||
		inv.TargetKind() != "service_account" || inv.Severity() != event.SeverityHigh {
		t.Fatalf("accessors mismatch: %+v", inv)
	}
}

func TestMustNewPanicsOnInvalid(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("MustNew did not panic on invalid definition")
		}
	}()
	MustNew("", "", CategoryIdentity, "", event.SeverityLow, nil)
}

func TestAppliesTo(t *testing.T) {
	inv := MustNew("i", "n", CategoryAgent, "agent", event.SeverityHigh, In("tools", "a"))
	if !inv.AppliesTo(Subject{Kind: "agent"}) {
		t.Error("should apply to matching kind")
	}
	if inv.AppliesTo(Subject{Kind: "service_account"}) {
		t.Error("should not apply to other kind")
	}
}

func TestEvaluateHoldsAndViolates(t *testing.T) {
	inv := MustNew("sa-not-admin", "service account not admin", CategoryIdentity,
		"service_account", event.SeverityHigh, NotIn("roles", "admin", "owner")).
		WithDescription("service accounts must never hold an admin role")

	if inv.Description() == "" {
		t.Error("description not set")
	}

	hold := inv.Evaluate(Subject{Kind: "service_account", ID: "ci", Attrs: map[string]Attr{"roles": {"deployer"}}})
	if hold.Violated() {
		t.Errorf("deployer should hold: %+v", hold)
	}
	if hold.InvariantID != "sa-not-admin" || hold.Subject.String() != "service_account/ci" {
		t.Errorf("result metadata mismatch: %+v", hold)
	}

	viol := inv.Evaluate(Subject{Kind: "service_account", ID: "ci", Attrs: map[string]Attr{"roles": {"deployer", "admin"}}})
	if !viol.Violated() {
		t.Fatal("admin role should violate")
	}
	if viol.Severity != event.SeverityHigh {
		t.Errorf("severity not carried: %v", viol.Severity)
	}
}
