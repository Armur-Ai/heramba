package main

import (
	"net/url"
	"time"

	"github.com/Armur-Ai/heramba/internal/alert"
	"github.com/Armur-Ai/heramba/internal/config"
	"github.com/Armur-Ai/heramba/internal/egress"
	"github.com/Armur-Ai/heramba/internal/enforce"
	"github.com/Armur-Ai/heramba/internal/ratelimit"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

// edgeEnforcement bundles the production edge enforcement plane serve wires up:
// the kernel-guarded rate-restrict adapter, the shared source restrictor the
// edge consults inline, the strategy engine authorised actions flow through,
// and the one blast-radius budget shared between that engine's kernel and the
// edge's inline-effect accountant (H3-ENF-04).
type edgeEnforcement struct {
	restrictor *ratelimit.SourceRestrictor
	adapter    *enforce.EdgeRateLimiter
	engine     *strategy.Engine
	budget     *strategy.BlastBudget
}

// inlineAccountant returns an accountant over the shared budget for the edge's
// inline effects, so inline and minted effects draw down one pool.
func (e *edgeEnforcement) inlineAccountant() *strategy.InlineBudgetAccountant {
	return strategy.NewInlineAccountant(e.budget)
}

// buildEdgeEnforcement constructs the production edge rate-restrict enforcement
// plane (H3-ENF-02 + H3-ENF-04). The adapter is the kernel-guarded
// strategy.Executor the decision plane submits authorised rate-restrict actions
// to; the restrictor is what serve wires into the edge; the engine routes every
// action through the guardrail kernel; and a single BlastBudget is shared
// between the engine's kernel and the edge's inline accountant.
//
// The engine's posture follows the runtime mode: enforce in PROTECT, shadow
// (validate-only) in OBSERVE, so OBSERVE mints nothing. The restriction rate/
// burst come from the configured rate limit with a conservative default
// (1 req/s, burst 1). The budget has no per-subject cap by default (accounting
// only — it tracks aggregate impact without tripping under ordinary load); a
// customer can configure caps later. Audit events are emitted into the sink.
func buildEdgeEnforcement(cfg config.Config, sink alert.Sink) *edgeEnforcement {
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

	posture := strategy.ModeShadow
	if cfg.Mode == config.ModeProtect {
		posture = strategy.ModeEnforce
	}
	budget := strategy.NewBlastBudget(time.Minute, 0) // accounting-only default: no per-subject cap
	engine := strategy.NewEngine(strategy.DefaultPolicy(), posture, adapter)
	engine.SetBudget(budget)

	return &edgeEnforcement{restrictor: restrictor, adapter: adapter, engine: engine, budget: budget}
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
