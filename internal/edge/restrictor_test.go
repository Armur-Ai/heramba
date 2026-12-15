package edge

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/config"
	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/ratelimit"
)

// A kernel-authorised per-source restriction, installed into the restrictor the
// edge consults, throttles exactly that source in PROTECT mode.
func TestEnforcedRestrictionThrottlesSourceAtEdge(t *testing.T) {
	up := newUpstream(t)
	defer up.Close()
	cfg := config.Default()
	cfg.Mode = config.ModeProtect
	cfg.Upstream = up.URL
	sink := &capSink{}
	e, _ := New(cfg, sink)

	restrictor := ratelimit.NewSourceRestrictor()
	// Restrict the test client (loopback) to a tiny rate with burst 1, so the
	// first request drains the bucket and subsequent ones are denied.
	restrictor.Restrict("127.0.0.1", 0.0001, 1, time.Now().Add(time.Hour))
	e.SetRestrictor(restrictor)

	srv := httptest.NewServer(e.Handler())
	defer srv.Close()

	codes := []int{}
	for i := 0; i < 2; i++ {
		resp, err := http.Get(srv.URL + "/api/x")
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		codes = append(codes, resp.StatusCode)
	}
	if codes[0] != http.StatusOK {
		t.Fatalf("first request (burst) should pass, got %d", codes[0])
	}
	if codes[1] != http.StatusTooManyRequests {
		t.Fatalf("second request from a restricted source should get 429, got %d", codes[1])
	}
	if sink.kinds()[event.KindRateLimited] < 1 {
		t.Fatalf("expected a rate_limited event, got %+v", sink.kinds())
	}

	// Releasing the restriction restores normal service.
	restrictor.Release("127.0.0.1")
	resp2, err := http.Get(srv.URL + "/api/x")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("a released source should pass, got %d", resp2.StatusCode)
	}
}

// Observe mode must never engage an enforced restriction (observe never alters
// traffic), even if one is installed.
func TestEnforcedRestrictionIgnoredInObserve(t *testing.T) {
	up := newUpstream(t)
	defer up.Close()
	cfg := config.Default() // observe
	cfg.Upstream = up.URL
	e, _ := New(cfg, &capSink{})

	restrictor := ratelimit.NewSourceRestrictor()
	restrictor.Restrict("127.0.0.1", 0.0001, 0, time.Now().Add(time.Hour))
	e.SetRestrictor(restrictor)

	srv := httptest.NewServer(e.Handler())
	defer srv.Close()
	for i := 0; i < 3; i++ {
		resp, err := http.Get(srv.URL + "/api/x")
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("observe must not throttle, got %d", resp.StatusCode)
		}
	}
}

// An unset restrictor is a pure no-op (backward compatibility).
func TestNilRestrictorIsNoOp(t *testing.T) {
	up := newUpstream(t)
	defer up.Close()
	cfg := config.Default()
	cfg.Mode = config.ModeProtect
	cfg.Upstream = up.URL
	e, _ := New(cfg, &capSink{}) // no SetRestrictor
	srv := httptest.NewServer(e.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/x")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("no restrictor should mean no throttling, got %d", resp.StatusCode)
	}
}
