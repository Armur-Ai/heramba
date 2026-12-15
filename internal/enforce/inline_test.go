package enforce

import (
	"context"
	"testing"

	"github.com/Armur-Ai/heramba/internal/egress"
)

func TestEgressControlDiscoveryAndHealth(t *testing.T) {
	fw := egress.NewWithMode(egress.ModeEnforce, []string{"a.example"}, nil, nil)
	c := NewEgressControl(fw)

	if err := c.ValidateConfig(); err != nil {
		t.Fatalf("a wired firewall should validate: %v", err)
	}
	if c.Capabilities().Name != "egress-firewall" {
		t.Fatal("capabilities must identify the control")
	}
	if len(c.Permissions()) == 0 {
		t.Fatal("the control must declare its least-privilege permission")
	}
	h := c.Health(context.Background())
	if !h.Healthy || h.Name != "egress-firewall" {
		t.Fatalf("a wired enforce firewall should be healthy, got %+v", h)
	}
	if h.Detail == "" {
		t.Fatal("health should report the posture")
	}
}

func TestEgressControlFailsClosedWhenUnwired(t *testing.T) {
	c := NewEgressControl(nil)
	if err := c.ValidateConfig(); err == nil {
		t.Fatal("an unwired egress control must fail config validation")
	}
	if c.Health(context.Background()).Healthy {
		t.Fatal("an unwired egress control must report unhealthy")
	}
}

func TestEgressControlReportsObservePosture(t *testing.T) {
	fw := egress.NewWithMode(egress.ModeObserve, nil, nil, nil)
	h := NewEgressControl(fw).Health(context.Background())
	if h.Detail == "" || h.Detail == "posture: off" {
		t.Fatalf("observe posture should be reported, got %q", h.Detail)
	}
}
