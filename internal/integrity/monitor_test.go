package integrity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// fakeClock is a deterministic, injectable clock (no real timers in tests).
type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestMonitor(t *testing.T, src *StaticSource, auth ChangeAuthorizer, store *evidence.Store) (*Monitor, *fakeClock) {
	t.Helper()
	signer, err := NewSigner([]byte("monitor-key"))
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	clk := &fakeClock{t: testTime}
	cfg := Config{
		Sources:    []StateSource{src},
		Authorizer: auth,
		Signer:     signer,
		Clock:      clk,
	}
	if store != nil {
		cfg.Emitter = NewEmitter(store)
	}
	m, err := NewMonitor(cfg)
	if err != nil {
		t.Fatalf("new monitor: %v", err)
	}
	return m, clk
}

func TestMonitorBootstrapThenCleanCheck(t *testing.T) {
	src := NewStaticSource("cfg", sampleState(CategoryAppConfig, "k", "v1"))
	m, _ := newTestMonitor(t, src, NewStaticAuthorizer(), nil)
	if err := m.Bootstrap(context.Background()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if m.Baseline().Version != 1 {
		t.Fatalf("baseline version = %d, want 1", m.Baseline().Version)
	}
	ev, err := m.Check(context.Background())
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if ev.HasDrift() {
		t.Fatalf("unchanged state should be clean, got %+v", ev.Drift)
	}
}

func TestMonitorEventTriggeredDriftEmitsOnceThenDedups(t *testing.T) {
	src := NewStaticSource("cfg", sampleState(CategorySecurityPolicy, "egress", "deny"))
	store := evidence.NewStore()
	m, _ := newTestMonitor(t, src, NewStaticAuthorizer(), store)
	if err := m.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Out-of-band mutation.
	src.Set(sampleState(CategorySecurityPolicy, "egress", "allow"))
	ev, err := m.Check(context.Background())
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !ev.HasDrift() {
		t.Fatal("mutation should drift")
	}
	events, facts, _, _ := store.Counts()
	if events != 1 || facts != 1 {
		t.Fatalf("first drift should emit 1 event+fact, got %d/%d", events, facts)
	}

	// A second identical check must NOT re-emit (dedup / bounded alarm).
	if _, err := m.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	events2, _, _, _ := store.Counts()
	if events2 != 1 {
		t.Fatalf("unchanged drift should not re-emit, got %d events", events2)
	}

	// A further mutation is a new signature and emits again.
	src.Set(sampleState(CategorySecurityPolicy, "egress", "allow-all"))
	if _, err := m.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	events3, _, _, _ := store.Counts()
	if events3 != 2 {
		t.Fatalf("changed drift should emit again, got %d events", events3)
	}
}

func TestMonitorAuthorizedChangeAdoptsBaselineNoEvidence(t *testing.T) {
	src := NewStaticSource("deploy", sampleState(CategoryDeploymentManifest, "app", "v1"))
	store := evidence.NewStore()
	auth := NewStaticAuthorizer()
	m, _ := newTestMonitor(t, src, auth, store)
	if err := m.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Authorise a deploy, then mutate.
	auth.Authorize(AuthorizedChange{ID: "deploy-7", Categories: []Category{CategoryDeploymentManifest}})
	src.Set(sampleState(CategoryDeploymentManifest, "app", "v2"))

	ev, err := m.Check(context.Background())
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if ev.HasDrift() || !ev.Rebaselined() {
		t.Fatalf("authorised deploy should re-baseline cleanly, got %+v", ev)
	}
	if m.Baseline().Version != 2 {
		t.Fatalf("baseline should advance to v2, got %d", m.Baseline().Version)
	}
	if e, f, _, _ := store.Counts(); e != 0 || f != 0 {
		t.Fatalf("authorised change must raise no evidence, got %d/%d", e, f)
	}

	// The adopted baseline is still verifiable.
	signer, _ := NewSigner([]byte("monitor-key"))
	if err := signer.Verify(m.Baseline()); err != nil {
		t.Fatalf("adopted baseline must stay signed/verifiable: %v", err)
	}
}

func TestMonitorBoundedCostFailsHonest(t *testing.T) {
	src := NewStaticSource("cfg",
		sampleState(CategoryAppConfig, "a", "1"),
		sampleState(CategoryAppConfig, "b", "2"),
		sampleState(CategoryAppConfig, "c", "3"),
	)
	signer, _ := NewSigner([]byte("k"))
	m, err := NewMonitor(Config{
		Sources:    []StateSource{src},
		Signer:     signer,
		Clock:      &fakeClock{t: testTime},
		MaxEntries: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	var be *BudgetError
	if err := m.Bootstrap(context.Background()); !errors.As(err, &be) || be.Kind != "entries" {
		t.Fatalf("over-budget bootstrap should fail with entries BudgetError, got %v", err)
	}
}

func TestMonitorSourceFailureIsFailClosed(t *testing.T) {
	src := NewStaticSource("cfg", sampleState(CategoryAppConfig, "k", "v"))
	m, _ := newTestMonitor(t, src, NewStaticAuthorizer(), nil)
	if err := m.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	src.Fail(errors.New("unreadable"))
	if _, err := m.Check(context.Background()); err == nil {
		t.Fatal("source failure must surface as an error, not silent no-drift")
	}
}

func TestNewMonitorRequiresSigner(t *testing.T) {
	if _, err := NewMonitor(Config{}); err != ErrNoKey {
		t.Fatalf("missing signer should be ErrNoKey, got %v", err)
	}
}
