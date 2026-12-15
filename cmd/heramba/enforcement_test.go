package main

import (
	"context"
	"testing"

	"github.com/Armur-Ai/heramba/internal/alert"
	"github.com/Armur-Ai/heramba/internal/config"
	"github.com/Armur-Ai/heramba/internal/egress"
	"github.com/Armur-Ai/heramba/internal/enforce"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

func TestBuildEdgeEnforcementIsConfiguredAndConformant(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = config.ModeProtect
	cfg.RateLimitRPS = 5
	cfg.RateLimitBurst = 10
	restrictor, adapter := buildEdgeEnforcement(cfg, alert.Discard)
	if restrictor == nil || adapter == nil {
		t.Fatal("expected a restrictor and adapter")
	}
	if err := adapter.ValidateConfig(); err != nil {
		t.Fatalf("adapter should validate when wired: %v", err)
	}
	if !adapter.Capabilities().Handles(strategy.ActionRateLimit) {
		t.Fatal("adapter should handle rate_limit actions")
	}
	if h := adapter.Health(context.Background()); !h.Healthy {
		t.Fatalf("adapter should be healthy, got %+v", h)
	}
	if v := enforce.ContractViolations(context.Background(), adapter); len(v) != 0 {
		t.Fatalf("serve-built adapter violates the contract: %v", v)
	}
}

func TestBuildEdgeEnforcementAppliesDefaultsWhenUnset(t *testing.T) {
	cfg := config.Default() // no rate limit configured
	_, adapter := buildEdgeEnforcement(cfg, nil)
	// A default restriction rate must still validate (fail-closed would reject rps<=0).
	if err := adapter.ValidateConfig(); err != nil {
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
