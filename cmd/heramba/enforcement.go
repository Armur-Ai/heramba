package main

import (
	"net/url"

	"github.com/Armur-Ai/heramba/internal/alert"
	"github.com/Armur-Ai/heramba/internal/config"
	"github.com/Armur-Ai/heramba/internal/egress"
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

// egressPosture maps the runtime config onto the egress firewall's posture:
// disabled => Off; PROTECT => Enforce (deny-by-default); OBSERVE => Observe
// (logs-not-blocks). This keeps the firewall OBSERVE-safe by default — it never
// blocks outbound connectivity in observe mode, only surfaces what it would.
func egressPosture(cfg config.Config) egress.Mode {
	if !cfg.Egress.Enabled {
		return egress.ModeOff
	}
	if cfg.Mode == config.ModeProtect {
		return egress.ModeEnforce
	}
	return egress.ModeObserve
}

// buildEgressFirewall constructs the callback/SSRF/exfil firewall (H3-ENF-03)
// that serve wires as the reverse proxy's upstream dialer. The allowlist is the
// configured hosts PLUS the upstream host itself, so enabling the firewall never
// blocks Heramba from reaching the app it fronts. Blocks/observations emit
// high-signal events into the provided evidence sink.
func buildEgressFirewall(cfg config.Config, sink alert.Sink) *egress.Firewall {
	hosts := append([]string(nil), cfg.Egress.AllowedHosts...)
	if u, err := url.Parse(cfg.Upstream); err == nil {
		if h := u.Hostname(); h != "" {
			hosts = append(hosts, h)
		}
	}
	return egress.NewWithMode(egressPosture(cfg), hosts, sink, nil)
}
