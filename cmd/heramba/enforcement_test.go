package main

import (
	"context"
	"testing"

	"github.com/Armur-Ai/heramba/internal/alert"
	"github.com/Armur-Ai/heramba/internal/config"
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
