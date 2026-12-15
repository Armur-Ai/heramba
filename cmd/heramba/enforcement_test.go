package main

import (
	"context"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/alert"
	"github.com/Armur-Ai/heramba/internal/config"
	"github.com/Armur-Ai/heramba/internal/egress"
	"github.com/Armur-Ai/heramba/internal/enforce"
	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

func TestBuildEdgeEnforcementIsConfiguredAndConformant(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = config.ModeProtect
	cfg.RateLimitRPS = 5
	cfg.RateLimitBurst = 10
	enf := buildEdgeEnforcement(cfg, alert.Discard)
	if enf.restrictor == nil || enf.adapter == nil || enf.engine == nil || enf.budget == nil {
		t.Fatal("expected a fully-built enforcement plane")
	}
	if err := enf.adapter.ValidateConfig(); err != nil {
		t.Fatalf("adapter should validate when wired: %v", err)
	}
	if !enf.adapter.Capabilities().Handles(strategy.ActionRateLimit) {
		t.Fatal("adapter should handle rate_limit actions")
	}
	if h := enf.adapter.Health(context.Background()); !h.Healthy {
		t.Fatalf("adapter should be healthy, got %+v", h)
	}
	if v := enforce.ContractViolations(context.Background(), enf.adapter); len(v) != 0 {
		t.Fatalf("serve-built adapter violates the contract: %v", v)
	}
}

func TestBuildEdgeEnforcementAppliesDefaultsWhenUnset(t *testing.T) {
	cfg := config.Default() // no rate limit configured
	enf := buildEdgeEnforcement(cfg, nil)
	// A default restriction rate must still validate (fail-closed would reject rps<=0).
	if err := enf.adapter.ValidateConfig(); err != nil {
		t.Fatalf("defaults should yield a valid adapter: %v", err)
	}
}

func TestEgressPostureMapping(t *testing.T) {
	off := config.Default()
	off.Egress.Enabled = false
	if egressPosture(off) != egress.ModeOff {
		t.Fatal("disabled egress should be ModeOff")
	}
	obs := config.Default() // observe
	obs.Egress.Enabled = true
	if egressPosture(obs) != egress.ModeObserve {
		t.Fatal("enabled + observe should be ModeObserve (logs-not-blocks)")
	}
	prot := config.Default()
	prot.Mode = config.ModeProtect
	prot.Egress.Enabled = true
	if egressPosture(prot) != egress.ModeEnforce {
		t.Fatal("enabled + protect should be ModeEnforce (deny-by-default)")
	}
}

func TestBuildEgressFirewallAllowlistsUpstreamHost(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = config.ModeProtect
	cfg.Egress.Enabled = true
	cfg.Egress.AllowedHosts = []string{"api.partner.example"}
	cfg.Upstream = "http://backend.internal:3000"
	fw := buildEgressFirewall(cfg, alert.Discard)
	if !fw.Allowed("backend.internal") {
		t.Fatal("the upstream host must be auto-allowlisted so the proxy can reach it")
	}
	if !fw.Allowed("api.partner.example") {
		t.Fatal("configured allowed hosts must be honoured")
	}
	if fw.Allowed("evil.example") {
		t.Fatal("an unlisted host must not be allowed under enforce")
	}
}

func TestBuildEgressFirewallOffIsPassThrough(t *testing.T) {
	cfg := config.Default() // egress disabled
	fw := buildEgressFirewall(cfg, alert.Discard)
	if fw.Mode() != egress.ModeOff {
		t.Fatal("default config should yield an off firewall")
	}
	if !fw.Allowed("anything.example") {
		t.Fatal("an off firewall allows everything")
	}
}

func TestEnforcementBudgetSharedBetweenMintedAndInline(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = config.ModeProtect
	enf := buildEdgeEnforcement(cfg, alert.Discard)
	acc := enf.inlineAccountant()

	// A minted low-impact action consumes the shared budget via the engine's kernel.
	act := strategy.NewAction(strategy.ActionRateLimit, strategy.Scope{SourceKey: "1.2.3.4"},
		strategy.ImpactLow, time.Minute, "test").
		WithEvidence(evidence.EvidenceRef{ID: evidence.NewID("se"), Note: "t"})
	ex := enf.engine.Submit(act)
	if ex.Status != strategy.StatusEnforced {
		t.Fatalf("protect-mode engine should enforce a low action, got %q", ex.Status)
	}
	used := acc.Used("source_key", "1.2.3.4")
	if used < 1 {
		t.Fatalf("the minted action must be visible to the inline accountant via the shared budget, used=%d", used)
	}
	// An inline effect adds to the SAME pool.
	if !acc.AccountInline("source_key", "1.2.3.4", "low") {
		t.Fatal("an inline effect should account against the shared budget")
	}
	if got := acc.Used("source_key", "1.2.3.4"); got != used+1 {
		t.Fatalf("inline + minted must share one budget, want %d got %d", used+1, got)
	}
}
