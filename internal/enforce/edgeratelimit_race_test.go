package enforce

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/ratelimit"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

// The production adapter must be safe under concurrent enforce/status/verify/
// rollback (the edge reads the restrictor on the hot path while the engine
// installs and reverses restrictions). Run with -race.
func TestEdgeRateLimiterConcurrent(t *testing.T) {
	restrictor := ratelimit.NewSourceRestrictor()
	adapter := NewEdgeRateLimiter(restrictor, nil, 5, 5)
	kernel := strategy.NewKernel(strategy.DefaultPolicy(), strategy.ModeEnforce, nil)

	const n = 64
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			src := fmt.Sprintf("10.0.0.%d", i)
			act := strategy.NewAction(strategy.ActionRateLimit, strategy.Scope{SourceKey: src},
				strategy.ImpactLow, time.Minute, "race").
				WithEvidence(evidence.EvidenceRef{ID: evidence.NewID("se"), Note: "t"})
			res := kernel.Authorize(strategy.Recommend(act))
			if res.Authorized == nil {
				t.Errorf("mint failed for %s: %q", src, res.Decision.Verdict)
				return
			}
			if _, err := strategy.Enforce(adapter, *res.Authorized); err != nil {
				t.Errorf("enforce %s: %v", src, err)
				return
			}
			// Concurrent reads of status/verify + restrictor hot-path check.
			_, _ = adapter.Status(context.Background(), act.ID)
			_, _ = adapter.Verify(context.Background(), act.ID)
			_, _ = restrictor.Allow(src)
			if err := strategy.ReverseAuthorized(adapter, *res.Authorized, "erl-"+string(act.ID)); err != nil {
				t.Errorf("reverse %s: %v", src, err)
			}
		}(i)
	}
	wg.Wait()

	if c := restrictor.ActiveCount(); c != 0 {
		t.Fatalf("all restrictions should be reversed, %d remain", c)
	}
}
