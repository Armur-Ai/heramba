package invariant

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

type fakeClock struct{ t time.Time }

func (f *fakeClock) Now() time.Time { return f.t }

func testEvaluator(t *testing.T, store *evidence.Store, excs ...Exception) (*Evaluator, *fakeClock) {
	t.Helper()
	reg := NewRegistry()
	reg.MustRegister(MustNew("sa-not-admin", "service account not admin", CategoryIdentity,
		"service_account", event.SeverityHigh, NotIn("roles", "admin")))
	var set *ExceptionSet
	if len(excs) > 0 {
		var err error
		set, err = NewExceptionSet(excs...)
		if err != nil {
			t.Fatalf("exception set: %v", err)
		}
	}
	clk := &fakeClock{t: time.Date(2026, 12, 15, 21, 0, 0, 0, time.UTC)}
	var em *Emitter
	if store != nil {
		em = NewEmitter(store)
	}
	ev, err := NewEvaluator(Config{Registry: reg, Exceptions: set, Emitter: em, Clock: clk})
	if err != nil {
		t.Fatalf("new evaluator: %v", err)
	}
	return ev, clk
}

func admin() Subject {
	return Subject{Kind: "service_account", ID: "ci", Attrs: map[string]Attr{"roles": {"admin"}}}
}
func clean() Subject {
	return Subject{Kind: "service_account", ID: "ci", Attrs: map[string]Attr{"roles": {"deployer"}}}
}

func TestNewEvaluatorRequiresRegistry(t *testing.T) {
	if _, err := NewEvaluator(Config{}); err == nil {
		t.Fatal("nil registry should be rejected")
	}
}

func TestCheckSubjectEmitsViolation(t *testing.T) {
	store := evidence.NewStore()
	ev, _ := testEvaluator(t, store)

	vs, err := ev.CheckSubject(admin())
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(vs) != 1 || !vs[0].Violated() || vs[0].Suppressed() {
		t.Fatalf("expected one un-suppressed violation: %+v", vs)
	}
	if events, facts, _, _ := store.Counts(); events != 1 || facts != 1 {
		t.Fatalf("expected evidence emitted: events=%d facts=%d", events, facts)
	}

	// a holding subject produces no violation and emits nothing more
	vs, _ = ev.CheckSubject(clean())
	if len(vs) != 0 {
		t.Fatalf("clean subject should have no violations: %+v", vs)
	}
}

func TestCheckSubjectExceptionDoesNotAlarm(t *testing.T) {
	store := evidence.NewStore()
	exc := Exception{ID: "bg", InvariantID: "sa-not-admin", SubjectID: "ci",
		Reason: "break-glass window", Approver: "alice"}
	ev, _ := testEvaluator(t, store, exc)

	vs, err := ev.CheckSubject(admin())
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(vs) != 1 {
		t.Fatalf("violation should still be computed: %+v", vs)
	}
	if !vs[0].Suppressed() || vs[0].Remediation != RemediationSuppressed {
		t.Errorf("violation should be suppressed: %+v", vs[0])
	}
	// The acceptance criterion: a matching exception does NOT alarm.
	if events, facts, _, _ := store.Counts(); events != 0 || facts != 0 {
		t.Fatalf("suppressed violation must emit no evidence: events=%d facts=%d", events, facts)
	}
}

func TestExpiredExceptionAlarmsAgain(t *testing.T) {
	store := evidence.NewStore()
	exc := Exception{ID: "bg", InvariantID: "sa-not-admin", SubjectID: "ci",
		Reason: "window", Approver: "alice",
		ExpiresAt: time.Date(2026, 12, 15, 21, 30, 0, 0, time.UTC)}
	ev, clk := testEvaluator(t, store, exc)

	// before expiry: suppressed
	vs, _ := ev.CheckSubject(admin())
	if !vs[0].Suppressed() {
		t.Fatal("should be suppressed before expiry")
	}
	// after expiry: alarms
	clk.t = clk.t.Add(time.Hour)
	vs, _ = ev.CheckSubject(admin())
	if vs[0].Suppressed() {
		t.Fatal("should alarm after exception expiry")
	}
	if events, _, _, _ := store.Counts(); events != 1 {
		t.Fatalf("expected one emission after expiry, got %d", events)
	}
}

func TestDedupAndRecurrence(t *testing.T) {
	store := evidence.NewStore()
	ev, _ := testEvaluator(t, store)

	// same unchanged violation across sweeps emits once
	for i := 0; i < 3; i++ {
		if _, err := ev.CheckSubject(admin()); err != nil {
			t.Fatalf("check: %v", err)
		}
	}
	if events, _, _, _ := store.Counts(); events != 1 {
		t.Fatalf("unchanged violation should emit once, got %d", events)
	}

	// clearing (invariant holds) then recurring alarms again
	ev.CheckSubject(clean())
	ev.CheckSubject(admin())
	if events, _, _, _ := store.Counts(); events != 2 {
		t.Fatalf("recurrence should re-alarm: got %d", events)
	}
}

func TestCheckAllFanOut(t *testing.T) {
	store := evidence.NewStore()
	ev, _ := testEvaluator(t, store)
	subjects := []Subject{
		clean(),
		{Kind: "service_account", ID: "sa2", Attrs: map[string]Attr{"roles": {"admin"}}},
		{Kind: "workload", ID: "w1"}, // no applicable invariant
	}
	vs, err := ev.CheckAll(subjects)
	if err != nil {
		t.Fatalf("check all: %v", err)
	}
	if len(vs) != 1 || vs[0].Subject.ID != "sa2" {
		t.Fatalf("expected one violation from sa2: %+v", vs)
	}
}
