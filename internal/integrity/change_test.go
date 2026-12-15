package integrity

import (
	"errors"
	"testing"
	"time"
)

func TestAuthorizedChangeCoversScope(t *testing.T) {
	now := testTime
	c := AuthorizedChange{
		ID:         "deploy-42",
		Categories: []Category{CategoryAppConfig},
		Keys:       []string{"svc/payments"},
		NotBefore:  now.Add(-time.Minute),
		NotAfter:   now.Add(time.Minute),
	}
	ref := Ref{Category: CategoryAppConfig, Key: "svc/payments"}
	if !c.Covers(ref, now) {
		t.Fatal("in-scope ref in window should be covered")
	}
	// Wrong key.
	if c.Covers(Ref{Category: CategoryAppConfig, Key: "svc/other"}, now) {
		t.Error("out-of-key ref should not be covered")
	}
	// Wrong category.
	if c.Covers(Ref{Category: CategoryInfraConfig, Key: "svc/payments"}, now) {
		t.Error("out-of-category ref should not be covered")
	}
	// Outside window.
	if c.Covers(ref, now.Add(time.Hour)) {
		t.Error("ref after window should not be covered")
	}
	if c.Covers(ref, now.Add(-time.Hour)) {
		t.Error("ref before window should not be covered")
	}
}

func TestAuthorizedChangeBlankScopeIsCategoryWide(t *testing.T) {
	c := AuthorizedChange{ID: "broad", Categories: []Category{CategorySecurityPolicy}}
	if !c.Covers(Ref{Category: CategorySecurityPolicy, Key: "anything"}, testTime) {
		t.Fatal("blank key scope should cover any key in the category")
	}
	if c.Covers(Ref{Category: CategoryAppConfig, Key: "x"}, testTime) {
		t.Fatal("category scope must still bound a blank key scope")
	}
}

func TestStaticAuthorizerWindowAndFailClosed(t *testing.T) {
	a := NewStaticAuthorizer()
	a.Authorize(AuthorizedChange{
		ID:        "d1",
		NotBefore: testTime.Add(-time.Minute),
		NotAfter:  testTime.Add(time.Minute),
	})
	got, err := a.ActiveChanges(testTime)
	if err != nil || len(got) != 1 {
		t.Fatalf("expected 1 active change, got %d err=%v", len(got), err)
	}
	if out, _ := a.ActiveChanges(testTime.Add(time.Hour)); len(out) != 0 {
		t.Fatalf("expired change should not be active, got %d", len(out))
	}

	boom := errors.New("change-mgmt API down")
	a.Fail(boom)
	if _, err := a.ActiveChanges(testTime); !errors.Is(err, boom) {
		t.Fatalf("failed authoriser must surface its error, got %v", err)
	}
}

func TestAuthorizesHelper(t *testing.T) {
	changes := []AuthorizedChange{
		{ID: "a", Categories: []Category{CategoryAppConfig}},
		{ID: "b", Keys: []string{"role/admin"}},
	}
	if id, ok := authorizes(changes, Ref{Category: CategoryAppConfig, Key: "x"}, testTime); !ok || id != "a" {
		t.Fatalf("expected authorisation a, got %q ok=%v", id, ok)
	}
	if id, ok := authorizes(changes, Ref{Category: CategoryIdentityPermissions, Key: "role/admin"}, testTime); !ok || id != "b" {
		t.Fatalf("expected authorisation b, got %q ok=%v", id, ok)
	}
	if _, ok := authorizes(changes, Ref{Category: CategoryInfraConfig, Key: "z"}, testTime); ok {
		t.Fatal("uncovered ref should not be authorised")
	}
}
