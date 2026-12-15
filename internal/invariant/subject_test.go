package invariant

import (
	"reflect"
	"testing"
)

func TestAttrValuesDedupSorted(t *testing.T) {
	a := Attr{"viewer", "admin", "viewer", "editor"}
	got := a.Values()
	want := []string{"admin", "editor", "viewer"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Values() = %v, want %v", got, want)
	}
	// receiver not mutated
	if len(a) != 4 {
		t.Fatalf("receiver mutated: %v", a)
	}
}

func TestAttrEmpty(t *testing.T) {
	if !(Attr(nil)).Empty() {
		t.Error("nil attr not empty")
	}
	if !(Attr{}).Empty() {
		t.Error("zero-len attr not empty")
	}
	if (Attr{"x"}).Empty() {
		t.Error("non-empty attr reported empty")
	}
	if (Attr(nil)).Values() != nil {
		t.Error("empty Values() should be nil")
	}
}

func TestSubjectAttrAbsentIsEmpty(t *testing.T) {
	s := Subject{Kind: "agent", ID: "a1", Attrs: map[string]Attr{"tools": {"search"}}}
	if s.Attr("missing") != nil || !s.Attr("missing").Empty() {
		t.Error("absent attr should be empty")
	}
	if !s.Has("tools") || s.Has("missing") {
		t.Error("Has mismatch")
	}
	// nil Attrs map is safe
	var z Subject
	if !z.Attr("x").Empty() || z.Has("x") {
		t.Error("nil Attrs map not handled")
	}
}

func TestSubjectRefString(t *testing.T) {
	s := Subject{Kind: "storage", ID: "bucket/exports"}
	if s.Ref().String() != "storage/bucket/exports" {
		t.Fatalf("ref string = %q", s.Ref().String())
	}
}
