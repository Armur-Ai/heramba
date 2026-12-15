package main

import (
	"github.com/Armur-Ai/heramba/internal/alert"
	"github.com/Armur-Ai/heramba/internal/config"
	"github.com/Armur-Ai/heramba/internal/enforce"
	"github.com/Armur-Ai/heramba/internal/ratelimit"
)

// buildEdgeEnforcement constructs the production edge rate-restrict enforcement
// adapter (H3-ENF-02) and the shared source restrictor the edge consults on its
// hot path. The restrictor is returned so serve can wire it into the edge; the
// adapter is the kernel-guarded strategy.Executor the decision plane submits
// authorised rate-restrict actions to.
//
// The restriction rate/burst come from the edge's configured rate limit, with a
// conservative default (1 req/s, burst 1) when none is configured, so an
// enforced restriction is always meaningfully tight. Enforcement audit events
// are emitted into the provided sink (the same evidence pipeline the edge uses).
func buildEdgeEnforcement(cfg config.Config, sink alert.Sink) (*ratelimit.SourceRestrictor, *enforce.EdgeRateLimiter) {
	rps := cfg.RateLimitRPS
	if rps <= 0 {
		rps = 1
	}
	burst := cfg.RateLimitBurst
	if burst < 1 {
		burst = 1
	}
	restrictor := ratelimit.NewSourceRestrictor()
	adapter := enforce.NewEdgeRateLimiter(restrictor, sink, rps, burst)
	return restrictor, adapter
}
