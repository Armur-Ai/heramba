package invariant

import (
	"errors"
	"testing"
	"time"
)

func TestExceptionValidate(t *testing.T) {
	base := Exception{ID: "e1", InvariantID: "inv", Reason: "migration", Approver: "alice"}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid exception errored: %v", err)
	}
	bad := []Exception{
		{InvariantID: "inv", Reason: "r", Approver: "a"}, // no id
		{ID: "e", Reason: "r", Approver: "a"},            // no invariant (blanket)
		{ID: "e", InvariantID: "inv", Approver: "a"},     // no reason
		{ID: "e", InvariantID: "inv", Reason: "r"},       // no approver
	}
	for i, e := range bad {
		if err := e.Validate(); err == nil || !errors.Is(err, ErrInvalidException) {
			t.Errorf("bad[%d] should be invalid: %v", i, err)
		}
	}
}

func TestExceptionMatchesScoping(t *testing.T) {
	now := time.Date(2026, 12, 15, 21, 0, 0, 0, time.UTC)
	s := Subject{Kind: "service_account", ID: "ci"}

	// invariant-only exception: matches any subject of that invariant
	e := Exception{ID: "e", InvariantID: "sa-not-admin", Reason: "r", Approver: "a"}
	if !e.Matches("sa-not-admin", s, now) {
		t.Error("invariant-scoped exception should match")
	}
	if e.Matches("other", s, now) {
		t.Error("should not match a different invariant")
	}

	// subject-scoped
	es := Exception{ID: "e", InvariantID: "sa-not-admin", SubjectKind: "service_account", SubjectID: "ci", Reason: "r", Approver: "a"}
	if !es.Matches("sa-not-admin", s, now) {
		t.Error("exact subject should match")
	}
	if es.Matches("sa-not-admin", Subject{Kind: "service_account", ID: "other"}, now) {
		t.Error("different subject id should not match")
	}
	if es.Matches("sa-not-admin", Subject{Kind: "agent", ID: "ci"}, now) {
		t.Error("different kind should not match")
	}
}

func TestExceptionExpiry(t *testing.T) {
	now := time.Date(2026, 12, 15, 21, 0, 0, 0, time.UTC)
	expired := Exception{ID: "e", InvariantID: "inv", Reason: "r", Approver: "a", ExpiresAt: now.Add(-time.Hour)}
	if expired.Active(now) || expired.Matches("inv", Subject{}, now) {
		t.Error("expired exception should not be active/match")
	}
	live := Exception{ID: "e", InvariantID: "inv", Reason: "r", Approver: "a", ExpiresAt: now.Add(time.Hour)}
	if !live.Active(now) {
		t.Error("unexpired exception should be active")
	}
}

func TestExceptionSetMatchAndValidation(t *testing.T) {
	now := time.Now().UTC()
	_, err := NewExceptionSet(Exception{ID: "bad"})
	if err == nil {
		t.Fatal("set with invalid exception should fail")
	}
	set, err := NewExceptionSet(
		Exception{ID: "e1", InvariantID: "a", Reason: "r", Approver: "x"},
		Exception{ID: "e2", InvariantID: "b", SubjectID: "s2", Reason: "r", Approver: "x"},
	)
	if err != nil {
		t.Fatalf("valid set errored: %v", err)
	}
	if set.Len() != 2 {
		t.Fatalf("len = %d", set.Len())
	}
	if _, ok := set.Match("a", Subject{Kind: "k", ID: "any"}, now); !ok {
		t.Error("e1 should match any subject of invariant a")
	}
	if _, ok := set.Match("b", Subject{Kind: "k", ID: "nope"}, now); ok {
		t.Error("e2 should not match wrong subject")
	}
	var nilSet *ExceptionSet
	if _, ok := nilSet.Match("a", Subject{}, now); ok || nilSet.Len() != 0 {
		t.Error("nil set should match nothing")
	}
}
