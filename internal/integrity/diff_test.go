package integrity

import (
	"strings"
	"testing"
)

func mustManifest(t *testing.T, version int, states ...ProtectedState) Manifest {
	t.Helper()
	m, err := BuildManifest(version, testTime, states)
	if err != nil {
		t.Fatalf("build manifest: %v", err)
	}
	return m
}

func TestDiffDetectsAddedRemovedModified(t *testing.T) {
	base := mustManifest(t, 1,
		sampleState(CategoryAppConfig, "keep", "same"),
		sampleState(CategoryAppConfig, "change", "old"),
		sampleState(CategorySecurityPolicy, "gone", "x"),
	)
	cur := mustManifest(t, 1,
		sampleState(CategoryAppConfig, "keep", "same"),
		sampleState(CategoryAppConfig, "change", "new"),
		sampleState(CategoryInfraConfig, "fresh", "y"),
	)
	changes := Diff(base, cur)
	got := map[string]ChangeType{}
	for _, c := range changes {
		got[c.Ref().String()] = c.Type
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 changes, got %d: %+v", len(got), changes)
	}
	want := map[string]ChangeType{
		"app_config/change":    ChangeModified,
		"infra_config/fresh":   ChangeAdded,
		"security_policy/gone": ChangeRemoved,
	}
	for ref, wt := range want {
		if got[ref] != wt {
			t.Errorf("%s: want %s got %s", ref, wt, got[ref])
		}
	}
	// The unchanged item must not appear.
	if _, ok := got["app_config/keep"]; ok {
		t.Error("unchanged item reported as drift")
	}
}

func TestDiffIdenticalIsEmpty(t *testing.T) {
	m := mustManifest(t, 1, sampleState(CategoryAppConfig, "a", "1"))
	if ch := Diff(m, m); len(ch) != 0 {
		t.Fatalf("identical manifests must diff empty, got %+v", ch)
	}
}

func TestChangeDescribeExactDifference(t *testing.T) {
	base := mustManifest(t, 1, sampleState(CategoryAppConfig, "change", "old"))
	cur := mustManifest(t, 1, sampleState(CategoryAppConfig, "change", "newer"))
	changes := Diff(base, cur)
	if len(changes) != 1 {
		t.Fatalf("want 1 change, got %d", len(changes))
	}
	d := changes[0].Describe()
	for _, want := range []string{"app_config/change", "content changed", "->", "size 3->5"} {
		if !strings.Contains(d, want) {
			t.Errorf("describe %q missing %q", d, want)
		}
	}
}

func TestDiffDeterministicOrder(t *testing.T) {
	base := mustManifest(t, 1)
	cur := mustManifest(t, 1,
		sampleState(CategorySecurityPolicy, "b", "1"),
		sampleState(CategoryAppConfig, "a", "1"),
	)
	a := Diff(base, cur)
	b := Diff(base, cur)
	if len(a) != 2 {
		t.Fatalf("want 2, got %d", len(a))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatal("diff order is not deterministic")
		}
	}
	if a[0].Category != CategoryAppConfig {
		t.Errorf("expected app_config sorted first, got %s", a[0].Category)
	}
}
