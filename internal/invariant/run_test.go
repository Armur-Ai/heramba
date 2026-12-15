package invariant

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

type errProvider struct{}

func (errProvider) Subjects(context.Context) ([]Subject, error) {
	return nil, errors.New("inventory unreachable")
}

func runEvaluator(t *testing.T, store *evidence.Store, provider SubjectProvider) *Evaluator {
	t.Helper()
	reg := NewRegistry()
	reg.MustRegister(MustNew("sa-not-admin", "service account not admin", CategoryIdentity,
		"service_account", event.SeverityHigh, NotIn("roles", "admin")))
	ev, err := NewEvaluator(Config{Registry: reg, Emitter: NewEmitter(store), Provider: provider,
		Clock: &fakeClock{t: time.Date(2026, 12, 15, 21, 0, 0, 0, time.UTC)}})
	if err != nil {
		t.Fatalf("new evaluator: %v", err)
	}
	return ev
}

func TestRunPeriodicSweep(t *testing.T) {
	store := evidence.NewStore()
	provider := StaticProvider{States: []Subject{
		{Kind: "service_account", ID: "ci", Attrs: map[string]Attr{"roles": {"admin"}}},
		{Kind: "service_account", ID: "ok", Attrs: map[string]Attr{"roles": {"viewer"}}},
	}}
	ev := runEvaluator(t, store, provider)

	ticks := make(chan time.Time)
	var got [][]Violation
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { done <- ev.Run(ctx, ticks, func(vs []Violation, err error) { got = append(got, vs) }) }()

	ticks <- time.Now() // one sweep
	ticks <- time.Now() // second sweep (dedup should keep emissions at 1)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("run returned %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 sweeps, got %d", len(got))
	}
	if events, _, _, _ := store.Counts(); events != 1 {
		t.Fatalf("unchanged violation should emit once across sweeps, got %d", events)
	}
}

func TestRunProviderErrorIsUncertainty(t *testing.T) {
	store := evidence.NewStore()
	ev := runEvaluator(t, store, errProvider{})
	ticks := make(chan time.Time)
	var lastErr error
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ev.Run(ctx, ticks, func(_ []Violation, err error) { lastErr = err }) }()
	ticks <- time.Now()
	cancel()
	<-done
	if lastErr == nil {
		t.Fatal("provider error should be surfaced as uncertainty, not swallowed")
	}
}

func TestRunStopsOnClosedTicks(t *testing.T) {
	store := evidence.NewStore()
	ev := runEvaluator(t, store, StaticProvider{})
	ticks := make(chan time.Time)
	close(ticks)
	if err := ev.Run(context.Background(), ticks, nil); err != nil {
		t.Fatalf("closed ticks should stop cleanly, got %v", err)
	}
}
