// Package enforce defines Heramba's reusable enforcement-adapter contract: the
// single shape every concrete enforcement integration conforms to — the edge
// source rate-restrictor, the egress containment firewall, and future WAF /
// identity-provider / service-mesh adapters.
//
// # Unifying the two existing seams
//
// Two enforcement seams already exist in the tree, and this package unifies them
// conceptually WITHOUT rewriting either (H3-ENF-01):
//
//   - strategy.Executor — the kernel-guarded effect seam (Enforce/Rollback). It
//     is the ONLY place an action has an external effect, and it is reachable
//     only through strategy.Enforce / strategy.ReverseAuthorized, which refuse
//     any AuthorizedAction the guardrail kernel did not mint. An Adapter EMBEDS
//     strategy.Executor, so every adapter IS an Executor and plugs straight into
//     strategy.Engine; the single-chokepoint guarantee (H1-KERN-04) is inherited
//     unchanged — this package adds no new path to a real effect.
//   - the internal/shield argv-adapter pattern (shield.Scanner: Name + Scan,
//     "capability discovery + invoke-and-normalize", honest Unavailable status
//     for a tool that is not installed). That half contributes the discovery,
//     config-validation, health, and audit-integration surface that an operator
//     needs to reason about an adapter before and after it acts.
//
// An Adapter is therefore the effect seam (from strategy) wrapped in the
// discovery/validation/verification surface (from shield), so one interface
// answers both "may I run this, and is it healthy?" and "apply it, under the
// kernel's authorisation only."
//
// # Defensive invariants this contract preserves
//
//   - Execute never happens on anything but a kernel-minted AuthorizedAction:
//     the only effect methods are the embedded Executor's Enforce/Rollback,
//     which are invoked via strategy.Enforce (fail-closed on an unminted token).
//   - Dry-run takes an inert strategy.Action, never an AuthorizedAction: a
//     dry-run must have no side effects by construction, so it is given no
//     authorisation to act on.
//   - A capability an adapter lacks is reported honestly (Capabilities), never
//     faked; an unconfigured or unhealthy adapter says so rather than silently
//     passing (mirrors shield's StatusUnavailable, invariant 6).
package enforce

import (
	"context"

	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

// Adapter is the reusable enforcement-adapter interface. It layers capability
// discovery, config validation, least-privilege permission declaration, action
// validation, dry-run, status, verification, reversal, health, and audit
// integration around the kernel-guarded strategy.Executor effect seam.
//
// The effect and reversal methods are the embedded Executor's Enforce and
// Rollback: an adapter gains an external effect only through them, and they are
// only ever reached via strategy.Enforce / strategy.ReverseAuthorized on a
// kernel-minted AuthorizedAction. Everything else on this interface is
// read-only discovery, validation, or verification and causes no effect.
type Adapter interface {
	// Executor is the kernel-guarded effect seam (Enforce mints the external
	// effect and returns a rollback token; Rollback reverses it). Embedding it
	// is what makes every Adapter usable directly as a strategy.Engine executor
	// and keeps the single-chokepoint guarantee intact.
	strategy.Executor

	// Capabilities reports, without side effects, what this adapter can do:
	// which action types it handles, and whether it supports dry-run and
	// reversal. Discovery is honest — an adapter never claims a capability it
	// does not implement.
	Capabilities() Capabilities

	// ValidateConfig checks the adapter's configuration is well-formed and
	// sufficient to act. It returns a non-nil error (never silently degrades)
	// when the adapter is misconfigured, so serve can fail closed at wiring
	// time rather than at the moment of enforcement.
	ValidateConfig() error

	// Permissions declares the least-privilege capabilities the adapter needs
	// from the environment to do its job (never broad admin). It is advisory
	// documentation for operators and audit, read-only.
	Permissions() []Permission

	// ValidateAction reports whether this adapter can act on the given (inert)
	// action — the right type, a bounded scope it understands — WITHOUT causing
	// any effect. A nil error means Enforce could handle an authorised form of
	// this action; a non-nil error explains why not.
	ValidateAction(a strategy.Action) error

	// DryRun predicts an action's scope and impact with NO side effects. It is
	// given an inert strategy.Action (never an AuthorizedAction) precisely
	// because a dry-run must not be able to enforce. Adapters that cannot
	// meaningfully predict report Available=false in the result.
	DryRun(ctx context.Context, a strategy.Action) (DryRun, error)

	// Status returns the adapter's current view of an action it enforced,
	// keyed by the action ID, so the engine/operator can ask "is this still in
	// force?" independently of the audit log.
	Status(ctx context.Context, id evidence.ID) (Status, error)

	// Verify checks, post-execution, that an enforced action's declared effect
	// actually holds (H3-VER-01). It never treats the mere absence of later
	// suspicious activity as proof; it checks the concrete control it installed.
	Verify(ctx context.Context, id evidence.ID) (Verification, error)

	// Health reports whether the adapter is presently able to enforce. An
	// unhealthy adapter is surfaced as such (fail-honest) rather than being
	// treated as a working no-op.
	Health(ctx context.Context) Health
}

// Capabilities is an adapter's honest self-description, returned by discovery.
type Capabilities struct {
	// Name is a stable, human- and machine-readable adapter identifier.
	Name string `json:"name"`
	// ActionTypes is the closed set of strategy.ActionType values this adapter
	// can enforce. An empty set means the adapter enforces nothing (discovery
	// only).
	ActionTypes []strategy.ActionType `json:"action_types"`
	// SupportsDryRun reports whether DryRun predicts a real effect (vs a
	// best-effort/unavailable stub).
	SupportsDryRun bool `json:"supports_dry_run"`
	// Reversible reports whether Rollback actually reverses the effect (some
	// controls are one-way; those declare false and the engine must not assume
	// reversal).
	Reversible bool `json:"reversible"`
	// Description is a short operator-facing summary.
	Description string `json:"description,omitempty"`
}

// Handles reports whether the adapter's capabilities cover an action type.
func (c Capabilities) Handles(t strategy.ActionType) bool {
	for _, at := range c.ActionTypes {
		if at == t {
			return true
		}
	}
	return false
}

// Permission is one least-privilege capability an adapter requires from its
// environment. It is documentation + audit material, not a grant.
type Permission struct {
	// Resource is what the permission is over (e.g. "edge", "egress",
	// "waf:rule"). Scope narrows it (e.g. "per-source", "allowlist").
	Resource string `json:"resource"`
	Scope    string `json:"scope,omitempty"`
	// Reason explains why the adapter needs it (for least-privilege review).
	Reason string `json:"reason,omitempty"`
}

// DryRun is the predicted outcome of an action, produced without side effects.
type DryRun struct {
	// Available is false when the adapter cannot predict this action (honest
	// gap); the other fields are then advisory only.
	Available bool `json:"available"`
	// Subject is the bounded target the action would affect ("source_key:1.2.3.4").
	Subject string `json:"subject,omitempty"`
	// PredictedImpact echoes the action's impact level for the operator.
	PredictedImpact strategy.Impact `json:"predicted_impact,omitempty"`
	// Summary is a short human-readable description of what would happen.
	Summary string `json:"summary,omitempty"`
}

// Status is an adapter's live view of a previously enforced action.
type Status struct {
	// Known is false when the adapter has no record of the action id.
	Known bool `json:"known"`
	// Active reports whether the control is currently in force.
	Active bool `json:"active"`
	// Detail is an optional human-readable note.
	Detail string `json:"detail,omitempty"`
}

// Verification is the result of checking that an action's effect holds.
type Verification struct {
	// Verified is true only when the adapter positively confirmed the control
	// is in place. Absence of later suspicious activity is NOT verification.
	Verified bool `json:"verified"`
	// Detail explains the check that was performed.
	Detail string `json:"detail,omitempty"`
}

// Health reports whether an adapter can presently enforce.
type Health struct {
	Name    string `json:"name"`
	Healthy bool   `json:"healthy"`
	Detail  string `json:"detail,omitempty"`
}
