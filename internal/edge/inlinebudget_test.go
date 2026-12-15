package edge

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Armur-Ai/heramba/internal/config"
	"github.com/Armur-Ai/heramba/internal/event"
)

// fakeBudget records inline accounting calls and can force a budget breach.
type fakeBudget struct {
	mu     sync.Mutex
	calls  []string // "kind:id:level"
	refuse bool
}

func (f *fakeBudget) AccountInline(kind, id, level string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, kind+":"+id+":"+level)
	return !f.refuse
}
func (f *fakeBudget) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// The inline static rate limiter registers its impact against the budget, and a
// budget breach is surfaced as a label on the rate_limited event.
func TestInlineRateLimitRegistersWithBudget(t *testing.T) {
	up := newUpstream(t)
	defer up.Close()
	cfg := config.Default()
	cfg.Mode = config.ModeProtect
	cfg.Upstream = up.URL
	cfg.RateLimitRPS = 1
	cfg.RateLimitBurst = 1
	sink := &capSink{}
	e, _ := New(cfg, sink)
	budget := &fakeBudget{refuse: true} // force the aggregate cap to be reached
	e.SetInlineBudget(budget)

	srv := httptest.NewServer(e.Handler())
	defer srv.Close()

	// First request passes (burst); second is throttled and accounts inline.
	_, _ = http.Get(srv.URL + "/api/x")
	resp, _ := http.Get(srv.URL + "/api/x")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second request should be throttled, got %d", resp.StatusCode)
	}
	if budget.count() == 0 {
		t.Fatal("the inline rate-limit should have registered with the budget")
	}
	// The breach must be surfaced on the event.
	var sawExhausted bool
	for _, ev := range sink.events {
		if ev.Kind == event.KindRateLimited && ev.Labels["budget"] == "exhausted" {
			sawExhausted = true
		}
	}
	if !sawExhausted {
		t.Fatal("a budget breach should be surfaced as budget=exhausted on the rate_limited event")
	}
}

// A nil budget is a pure no-op: the throttle still applies, nothing is accounted.
func TestInlineRateLimitNilBudgetNoOp(t *testing.T) {
	up := newUpstream(t)
	defer up.Close()
	cfg := config.Default()
	cfg.Mode = config.ModeProtect
	cfg.Upstream = up.URL
	cfg.RateLimitRPS = 1
	cfg.RateLimitBurst = 1
	sink := &capSink{}
	e, _ := New(cfg, sink) // no SetInlineBudget
	srv := httptest.NewServer(e.Handler())
	defer srv.Close()
	_, _ = http.Get(srv.URL + "/api/x")
	resp, _ := http.Get(srv.URL + "/api/x")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("throttle must still apply without a budget, got %d", resp.StatusCode)
	}
}
