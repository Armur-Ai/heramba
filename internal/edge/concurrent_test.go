package edge

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/config"
	"github.com/Armur-Ai/heramba/internal/egress"
	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/ratelimit"
)

// safeSink is a concurrency-safe alert sink for the hot-path race test.
type safeSink struct {
	mu sync.Mutex
	n  int
}

func (s *safeSink) Emit(event.Event) error {
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
	return nil
}

// The edge hot path must be race-free with the enforcement restrictor, the
// inline blast-radius budget, and the egress firewall all wired, under
// concurrent requests. Run with -race.
func TestEdgeHotPathConcurrentEnforcement(t *testing.T) {
	up := newUpstream(t)
	defer up.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeProtect
	cfg.Upstream = up.URL
	cfg.RateLimitRPS = 100 // high enough that most requests pass
	cfg.RateLimitBurst = 100

	sink := &safeSink{}
	fw := egress.NewWithMode(egress.ModeObserve, nil, sink, nil) // observe: never blocks the upstream
	e, err := New(cfg, sink, WithUpstreamDialContext(fw.DialContext))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	restrictor := ratelimit.NewSourceRestrictor()
	restrictor.Restrict("1.2.3.4", 1, 1, time.Now().Add(time.Hour)) // a restriction on a source we never use
	e.SetRestrictor(restrictor)
	e.SetInlineBudget(&fakeBudget{}) // accounts (allows) every inline effect

	srv := httptest.NewServer(e.Handler())
	defer srv.Close()

	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Get(srv.URL + "/api/x")
			if err == nil {
				resp.Body.Close()
			}
		}()
	}
	// Concurrently mutate the restrictor to exercise the hot-path read/write race.
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			restrictor.Active("1.2.3.4")
			restrictor.ActiveCount()
		}()
	}
	wg.Wait()
}
