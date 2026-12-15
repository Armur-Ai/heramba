package invariant

import (
	"errors"
	"testing"

	"github.com/Armur-Ai/heramba/internal/event"
)

func inv(id, kind string) Invariant {
	return MustNew(id, "name "+id, CategoryIdentity, kind, event.SeverityMedium, Present("x"))
}

func TestRegistryRegisterAndGet(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(inv("a", "service_account")); err != nil {
		t.Fatalf("register: %v", err)
	}
	if r.Len() != 1 {
		t.Fatalf("len = %d", r.Len())
	}
	got, ok := r.Get("a")
	if !ok || got.ID() != "a" {
		t.Fatalf("get: %v %v", got, ok)
	}
	if _, ok := r.Get("missing"); ok {
		t.Fatal("missing should not be found")
	}
}

func TestRegistryDuplicateRejected(t *testing.T) {
	r := NewRegistry()
	_ = r.Register(inv("a", "k1"))
	err := r.Register(inv("a", "k2"))
	if err == nil || !errors.Is(err, ErrInvalidInvariant) {
		t.Fatalf("duplicate id should be rejected: %v", err)
	}
	// original not overwritten
	got, _ := r.Get("a")
	if got.TargetKind() != "k1" {
		t.Fatalf("duplicate overwrote original: %q", got.TargetKind())
	}
}

func TestRegistryAllStableOrder(t *testing.T) {
	r := NewRegistry()
	r.MustRegister(inv("c", "k"), inv("a", "k"), inv("b", "k"))
	all := r.All()
	if len(all) != 3 || all[0].ID() != "a" || all[1].ID() != "b" || all[2].ID() != "c" {
		t.Fatalf("All not sorted by id: %v", []string{all[0].ID(), all[1].ID(), all[2].ID()})
	}
}

func TestRegistryApplicableByKind(t *testing.T) {
	r := NewRegistry()
	r.MustRegister(inv("sa1", "service_account"), inv("sa2", "service_account"), inv("ag1", "agent"))
	app := r.Applicable(Subject{Kind: "service_account", ID: "x"})
	if len(app) != 2 || app[0].ID() != "sa1" || app[1].ID() != "sa2" {
		t.Fatalf("applicable mismatch: %d", len(app))
	}
	if len(r.Applicable(Subject{Kind: "workload"})) != 0 {
		t.Fatal("no workload invariants expected")
	}
}
