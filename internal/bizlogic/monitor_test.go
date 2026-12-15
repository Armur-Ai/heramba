package bizlogic

import (
	"sync"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
)

// lab04Spec mirrors the lab 04 business-logic oracle: an object-ownership op and
// a two-step purchase workflow.
func lab04Spec() *Spec {
	return &Spec{
		Operations: []Operation{
			{ID: "getProject", Method: "GET", PathTemplate: "/api/projects/{id}", OwnershipParam: "id", ResourceType: "project"},
			{ID: "createCart", Method: "POST", PathTemplate: "/api/cart"},
			{ID: "checkout", Method: "POST", PathTemplate: "/api/cart/checkout"},
		},
		Workflows: []Workflow{{
			ID: "purchase", Start: "start",
			Transitions: map[string][]Transition{
				"start": {{OpID: "createCart", To: "cart"}},
				"cart":  {{OpID: "checkout", To: "done"}},
			},
		}},
	}
}

func TestMonitorEmitsOnBOLAAndSequence(t *testing.T) {
	var emitted []event.Event
	m := NewMonitor(lab04Spec(), func(e event.Event) error {
		emitted = append(emitted, e)
		return nil
	})
	now := time.Now()

	// Authorized object access: no finding, no emit.
	if fs, _ := m.Observe(Request{Time: now, Method: "GET", Path: "/api/projects/mine", ActorID: "u1", Role: "viewer", ObjectOwned: true}); len(fs) != 0 {
		t.Fatalf("authorized access produced findings: %+v", fs)
	}
	// BOLA: one finding, one emit.
	if fs, _ := m.Observe(Request{Time: now, Method: "GET", Path: "/api/projects/theirs", ActorID: "u1", Role: "viewer", ObjectOwned: false}); len(fs) != 1 || fs[0].Kind != FindingBOLA {
		t.Fatalf("BOLA not detected: %+v", fs)
	}
	// Workflow skip: checkout before cart (fresh actor).
	if fs, _ := m.Observe(Request{Time: now, Method: "POST", Path: "/api/cart/checkout", ActorID: "u2", Role: "member"}); len(fs) == 0 {
		t.Fatal("workflow skip not detected")
	}

	if len(emitted) != 2 {
		t.Fatalf("expected 2 emitted events (BOLA + sequence), got %d", len(emitted))
	}
	for _, e := range emitted {
		if e.Labels["sensor"] != Sensor {
			t.Errorf("emitted event missing bizlogic sensor tag: %+v", e.Labels)
		}
	}

	req, fnd := m.Stats()
	if req != 3 || fnd != 2 {
		t.Fatalf("stats requests=%d findings=%d, want 3/2", req, fnd)
	}
}

func TestMonitorSinkErrorDoesNotStopDetection(t *testing.T) {
	m := NewMonitor(lab04Spec(), func(event.Event) error { return errSink })
	fs, err := m.Observe(Request{Time: time.Now(), Method: "GET", Path: "/api/projects/x", ActorID: "u1", ObjectOwned: false})
	if len(fs) != 1 {
		t.Fatalf("detection should proceed despite sink error, got %+v", fs)
	}
	if err != errSink {
		t.Fatalf("sink error should surface, got %v", err)
	}
}

func TestMonitorConcurrentObserve(t *testing.T) {
	var mu sync.Mutex
	count := 0
	m := NewMonitor(lab04Spec(), func(event.Event) error {
		mu.Lock()
		count++
		mu.Unlock()
		return nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, _ = m.Observe(Request{Time: time.Now(), Method: "GET", Path: "/api/projects/x", ActorID: "u", ObjectOwned: false})
		}(i)
	}
	wg.Wait()
	if req, _ := m.Stats(); req != 50 {
		t.Fatalf("expected 50 observed requests, got %d", req)
	}
}

var errSink = errTest("sink down")

type errTest string

func (e errTest) Error() string { return string(e) }
