package integrity

import (
	"errors"
	"testing"
	"time"
)

var testTime = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func TestHashContentDomainSeparation(t *testing.T) {
	// Concatenation-ambiguous inputs must not collide: ("ab","c") vs ("a","bc").
	h1 := HashContent(CategoryAppConfig, "ab", []byte("c"))
	h2 := HashContent(CategoryAppConfig, "a", []byte("bc"))
	if h1 == h2 {
		t.Fatal("domain separation failed: ambiguous (key,content) split collided")
	}
	// Same inputs are stable.
	if HashContent(CategoryAppConfig, "k", []byte("v")) != HashContent(CategoryAppConfig, "k", []byte("v")) {
		t.Fatal("hash is not deterministic")
	}
	// Category participates in the hash.
	if HashContent(CategoryAppConfig, "k", []byte("v")) == HashContent(CategoryInfraConfig, "k", []byte("v")) {
		t.Fatal("category must change the hash")
	}
}

func TestBuildManifestDeterministicAndSorted(t *testing.T) {
	states := []ProtectedState{
		sampleState(CategorySecurityPolicy, "egress", "deny"),
		sampleState(CategoryAppConfig, "z", "1"),
		sampleState(CategoryAppConfig, "a", "2"),
	}
	m1, err := BuildManifest(1, testTime, states)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if m1.Schema != ManifestSchema || m1.Version != 1 {
		t.Fatalf("unexpected header: %+v", m1)
	}
	// Entries sorted: app_config/a, app_config/z, security_policy/egress.
	wantKeys := []string{"a", "z", "egress"}
	for i, w := range wantKeys {
		if m1.Entries[i].Key != w {
			t.Errorf("position %d: want %q got %q", i, w, m1.Entries[i].Key)
		}
	}
	// Reordering the input yields a byte-identical manifest.
	reordered := []ProtectedState{states[2], states[0], states[1]}
	m2, _ := BuildManifest(1, testTime, reordered)
	b1, _ := m1.canonicalBytes()
	b2, _ := m2.canonicalBytes()
	if string(b1) != string(b2) {
		t.Fatal("manifest canonical form depends on input order")
	}
}

func TestBuildManifestRejectsDuplicateAndInvalid(t *testing.T) {
	dup := []ProtectedState{
		sampleState(CategoryAppConfig, "k", "1"),
		sampleState(CategoryAppConfig, "k", "2"),
	}
	if _, err := BuildManifest(1, testTime, dup); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("duplicate ref should be rejected, got %v", err)
	}
	bad := []ProtectedState{{Category: "nope", Key: "k"}}
	if _, err := BuildManifest(1, testTime, bad); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("invalid state should be rejected, got %v", err)
	}
}

func TestManifestIndex(t *testing.T) {
	m, _ := BuildManifest(1, testTime, []ProtectedState{
		sampleState(CategoryAppConfig, "a", "1"),
		sampleState(CategoryInfraConfig, "b", "2"),
	})
	idx := m.index()
	if _, ok := idx[Ref{Category: CategoryAppConfig, Key: "a"}]; !ok {
		t.Fatal("index missing app_config/a")
	}
	if len(idx) != 2 {
		t.Fatalf("index size %d != 2", len(idx))
	}
}
