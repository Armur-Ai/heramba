package integrity

import (
	"context"
	"errors"
	"testing"
	"time"
)

func sampleState(cat Category, key, content string) ProtectedState {
	return ProtectedState{
		Category:   cat,
		Key:        key,
		Content:    []byte(content),
		ObservedAt: time.Unix(1700000000, 0).UTC(),
	}
}

func TestProtectedStateValidate(t *testing.T) {
	good := sampleState(CategoryAppConfig, "svc/payments", "a=1")
	if err := good.Validate(); err != nil {
		t.Fatalf("valid state rejected: %v", err)
	}
	empty := sampleState(CategoryAppConfig, "svc/empty", "")
	if err := empty.Validate(); err != nil {
		t.Fatalf("empty content must be allowed: %v", err)
	}
	for _, bad := range []ProtectedState{
		{Category: "bogus", Key: "k"},
		{Category: CategoryAppConfig, Key: ""},
	} {
		if err := bad.Validate(); !errors.Is(err, ErrInvalidState) {
			t.Errorf("state %+v should fail validation with ErrInvalidState, got %v", bad, err)
		}
	}
}

func TestStaticSourceSnapshotIsDefensiveCopy(t *testing.T) {
	src := NewStaticSource("test", sampleState(CategoryAppConfig, "k", "v"))
	snap, err := src.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if len(snap) != 1 {
		t.Fatalf("want 1 state, got %d", len(snap))
	}
	snap[0].Key = "mutated"
	snap2, _ := src.Snapshot(context.Background())
	if snap2[0].Key != "k" {
		t.Fatal("Snapshot must return a defensive copy; caller mutation leaked")
	}
}

func TestStaticSourceFailIsFailClosed(t *testing.T) {
	boom := errors.New("backing store unreachable")
	src := NewStaticSource("idp", sampleState(CategoryIdentityPermissions, "role/x", "admin"))
	src.Fail(boom)
	if _, err := src.Snapshot(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("failed source must return its error, got %v", err)
	}
}

func TestCollectSnapshotSortsAndFailsClosed(t *testing.T) {
	a := NewStaticSource("a",
		sampleState(CategorySecurityPolicy, "egress", "deny"),
		sampleState(CategoryAppConfig, "b", "2"),
	)
	b := NewStaticSource("b", sampleState(CategoryAppConfig, "a", "1"))
	got, err := collectSnapshot(context.Background(), []StateSource{a, b})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	// Sorted by category then key: app_config/a, app_config/b, security_policy/egress.
	wantKeys := []string{"a", "b", "egress"}
	for i, w := range wantKeys {
		if got[i].Key != w {
			t.Errorf("position %d: want key %q, got %q", i, w, got[i].Key)
		}
	}

	b.Fail(errors.New("down"))
	_, err = collectSnapshot(context.Background(), []StateSource{a, b})
	var se *SourceError
	if !errors.As(err, &se) || se.Source != "b" {
		t.Fatalf("expected SourceError from source b, got %v", err)
	}
}

func TestCollectSnapshotHonoursContext(t *testing.T) {
	src := NewStaticSource("a", sampleState(CategoryAppConfig, "k", "v"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := collectSnapshot(ctx, []StateSource{src}); err == nil {
		t.Fatal("cancelled context should abort snapshot")
	}
}
