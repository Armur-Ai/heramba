package invariant

import (
	"strings"
	"testing"
)

func subj(attrs map[string]Attr) Subject {
	return Subject{Kind: "k", ID: "id", Attrs: attrs}
}

func TestInCondMembershipAndContainment(t *testing.T) {
	c := In("tools", "search", "read", "summarize")
	// scalar membership: single approved value
	if o := c.Eval(subj(map[string]Attr{"tools": {"search"}})); !o.Holds {
		t.Errorf("single approved value should hold: %s", o.Detail)
	}
	// set containment: all values approved
	if o := c.Eval(subj(map[string]Attr{"tools": {"search", "read"}})); !o.Holds {
		t.Errorf("subset should hold: %s", o.Detail)
	}
	// one value outside the approved set violates
	o := c.Eval(subj(map[string]Attr{"tools": {"search", "shell_exec"}}))
	if o.Holds {
		t.Fatal("value outside approved set should violate")
	}
	if !strings.Contains(o.Detail, "shell_exec") {
		t.Errorf("detail should name the offending value: %q", o.Detail)
	}
	// empty attribute holds vacuously
	if o := c.Eval(subj(nil)); !o.Holds {
		t.Errorf("empty attr should hold vacuously for In: %s", o.Detail)
	}
}

func TestNotInCond(t *testing.T) {
	c := NotIn("roles", "admin", "owner", "root")
	if o := c.Eval(subj(map[string]Attr{"roles": {"viewer", "editor"}})); !o.Holds {
		t.Errorf("non-forbidden roles should hold: %s", o.Detail)
	}
	if o := c.Eval(subj(nil)); !o.Holds {
		t.Errorf("no roles should hold (not an admin): %s", o.Detail)
	}
	o := c.Eval(subj(map[string]Attr{"roles": {"viewer", "admin"}}))
	if o.Holds {
		t.Fatal("forbidden role should violate")
	}
	if !strings.Contains(o.Detail, "admin") {
		t.Errorf("detail should name forbidden value: %q", o.Detail)
	}
}

func TestPresentCond(t *testing.T) {
	c := Present("provenance")
	if o := c.Eval(subj(map[string]Attr{"provenance": {"signer-a"}})); !o.Holds {
		t.Error("present attr should hold")
	}
	if o := c.Eval(subj(nil)); o.Holds {
		t.Error("absent attr should fail Present (fail closed)")
	}
}

func TestAndOrNot(t *testing.T) {
	inApproved := In("provenance", "signer-a", "signer-b")
	req := And(Present("provenance"), inApproved)

	// present + approved -> holds
	if o := req.Eval(subj(map[string]Attr{"provenance": {"signer-a"}})); !o.Holds {
		t.Errorf("present+approved should hold: %s", o.Detail)
	}
	// absent -> And fails closed even though In would hold vacuously
	if o := req.Eval(subj(nil)); o.Holds {
		t.Error("absent provenance must fail the And")
	}
	// present but unapproved -> fails
	if o := req.Eval(subj(map[string]Attr{"provenance": {"attacker"}})); o.Holds {
		t.Error("unapproved provenance must fail")
	}

	// Or: holds if either branch holds; empty Or fails closed
	or := Or(In("x", "a"), In("x", "b"))
	if o := or.Eval(subj(map[string]Attr{"x": {"b"}})); !o.Holds {
		t.Error("Or should hold when one branch holds")
	}
	if o := or.Eval(subj(map[string]Attr{"x": {"c"}})); o.Holds {
		t.Error("Or should fail when no branch holds")
	}
	if o := (Or()).Eval(subj(nil)); o.Holds {
		t.Error("empty Or should fail closed")
	}
	if o := (And()).Eval(subj(nil)); !o.Holds {
		t.Error("empty And should hold (vacuous truth)")
	}

	// Not inverts
	n := Not(Present("x"))
	if o := n.Eval(subj(nil)); !o.Holds {
		t.Error("Not(Present) should hold when absent")
	}
	if o := n.Eval(subj(map[string]Attr{"x": {"v"}})); o.Holds {
		t.Error("Not(Present) should fail when present")
	}
}

func TestConditionDeterministic(t *testing.T) {
	c := In("tools", "b", "a", "c")
	s := subj(map[string]Attr{"tools": {"c", "a"}})
	first := c.Eval(s)
	for i := 0; i < 100; i++ {
		if got := c.Eval(s); got != first {
			t.Fatalf("non-deterministic eval: %+v != %+v", got, first)
		}
	}
	// String is stable structure over policy values
	if !strings.Contains(c.String(), "tools") {
		t.Errorf("String should mention key: %q", c.String())
	}
}
