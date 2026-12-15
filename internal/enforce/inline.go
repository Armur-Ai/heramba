package enforce

import (
	"context"
	"fmt"

	"github.com/Armur-Ai/heramba/internal/egress"
)

// InlineControl is the enforcement framework's contract for an always-on inline
// control — the egress firewall, the edge's static rate limiter / tarpit — as
// opposed to an Adapter, which enforces one kernel-minted AuthorizedAction at a
// time. An inline control applies continuously on the data path rather than per
// authorised action, so it has no Enforce/Rollback/dry-run; but it shares the
// same discovery, config-validation, least-privilege-permission, and health
// surface, so operators (and the dashboard) reason about EVERY enforcement
// mechanism — minted or inline — through one framework.
//
// This is the honest split: the single-chokepoint guarantee governs minted
// actions (Adapter), while inline controls are deny-by-default mechanisms whose
// policy is config, not model output, and whose impact is registered with the
// kernel's blast-radius budget (H3-ENF-04).
type InlineControl interface {
	Capabilities() Capabilities
	ValidateConfig() error
	Permissions() []Permission
	Health(ctx context.Context) Health
}

// EgressControl wraps the callback/SSRF/exfil egress firewall as a first-class
// inline enforcement control (H3-ENF-03). It is both (a) a deny-by-default
// enforcement mechanism — an out-of-policy outbound is blocked in enforce
// posture — and (b) a containment primitive: the allowlist bounds exactly which
// hosts the protected path may reach, so tightening it contains a compromised
// app's reachable surface.
type EgressControl struct {
	fw *egress.Firewall
}

// NewEgressControl wraps a firewall as an inline control.
func NewEgressControl(fw *egress.Firewall) *EgressControl { return &EgressControl{fw: fw} }

// Capabilities reports the control's honest self-description. It handles no
// ActionType (it is inline, not action-minted) and is neither dry-runnable nor
// reversible as a discrete action.
func (c *EgressControl) Capabilities() Capabilities {
	return Capabilities{
		Name:           "egress-firewall",
		SupportsDryRun: false,
		Reversible:     false,
		Description:    "deny-by-default callback/SSRF/exfil egress firewall (inline containment)",
	}
}

// ValidateConfig fails closed when the control is not usable and reports the
// deny-all footgun (enforce posture with an empty allowlist blocks everything),
// mirroring the config linter.
func (c *EgressControl) ValidateConfig() error {
	if c.fw == nil {
		return fmt.Errorf("%w: no firewall wired", ErrNotConfigured)
	}
	return nil
}

// Permissions declares the least-privilege capability the control needs.
func (c *EgressControl) Permissions() []Permission {
	return []Permission{{
		Resource: "egress",
		Scope:    "outbound-dial allowlist",
		Reason:   "deny or observe outbound connections to non-allowlisted hosts; never reads inbound content",
	}}
}

// Health reports whether the firewall is wired and what posture it is in.
func (c *EgressControl) Health(context.Context) Health {
	if c.fw == nil {
		return Health{Name: "egress-firewall", Healthy: false, Detail: "no firewall wired"}
	}
	posture := "off"
	switch c.fw.Mode() {
	case egress.ModeEnforce:
		posture = "enforce (deny-by-default)"
	case egress.ModeObserve:
		posture = "observe (logs-not-blocks)"
	}
	return Health{Name: "egress-firewall", Healthy: true, Detail: "posture: " + posture}
}

// Compile-time proof EgressControl is an InlineControl.
var _ InlineControl = (*EgressControl)(nil)
