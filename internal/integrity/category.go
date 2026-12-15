// Package integrity is Heramba's state-integrity subsystem: it fingerprints the
// customer-controlled state that *must not* change out-of-band — configuration,
// policies, identity permissions, approved software versions, deployment
// manifests, agent/tool definitions — into signed baselines, then detects drift
// from those baselines.
//
// Three rules shape the whole package, straight from the engineering mandate:
//
//   - It observes bytes, it does not interpret them. Protected state is hashed,
//     never parsed as instructions; untrusted content can never steer the
//     subsystem's behaviour (invariant 3).
//   - Drift is an Observation, not an accusation. A detected change is a
//     cryptographic fact ("the bytes under this key changed from hash A to hash
//     B, and no authorised change covers it"), emitted into internal/evidence as
//     an Observation/Fact — never a confident claim about who did it or why
//     (invariant 5, 10).
//   - It fails closed and honest. A source it cannot read, or an authoriser it
//     cannot reach, is surfaced as uncertainty — never silently treated as
//     "no drift" (invariant 6).
//
// A config snapshot is NOT a full system backup; see docs/state-integrity.md for
// exactly what this does and does not cover.
package integrity

// Category classifies a kind of protected state that the subsystem fingerprints
// for drift. The set is deliberately closed and defensive: each names a class of
// state whose silent, out-of-band mutation is a security concern worth an
// evidence record.
type Category string

const (
	// CategoryAppConfig is application configuration (feature flags, tunables,
	// connection settings) whose unexpected change can alter behaviour.
	CategoryAppConfig Category = "app_config"
	// CategoryInfraConfig is infrastructure configuration (cloud resource
	// settings, network rules, cluster config).
	CategoryInfraConfig Category = "infra_config"
	// CategorySecurityPolicy is security policy content (authz rules, WAF rules,
	// egress policy, guardrail policy).
	CategorySecurityPolicy Category = "security_policy"
	// CategoryIdentityPermissions is the effective permission set granted to an
	// identity (role bindings, group membership, grants).
	CategoryIdentityPermissions Category = "identity_permissions"
	// CategoryApprovedSoftware is the set of approved software versions / images
	// a workload is permitted to run.
	CategoryApprovedSoftware Category = "approved_software"
	// CategoryDeploymentManifest is a deployment manifest (k8s manifest, IaC
	// plan output, release descriptor).
	CategoryDeploymentManifest Category = "deployment_manifest"
	// CategoryAgentConfig is the configuration of a customer AI agent (its
	// system instructions reference, model binding, guardrail wiring).
	CategoryAgentConfig Category = "agent_config"
	// CategoryToolPermissions is the set of tools / capabilities an agent is
	// permitted to invoke (its approved capability set).
	CategoryToolPermissions Category = "tool_permissions"
	// CategoryCriticalAppState is critical application state whose integrity the
	// customer explicitly protects (a trust store, an allowlist, a key set).
	CategoryCriticalAppState Category = "critical_app_state"
)

// Categories returns every protected-state category in a stable order. It is a
// fresh slice on each call; callers may mutate it freely.
func Categories() []Category {
	return []Category{
		CategoryAppConfig,
		CategoryInfraConfig,
		CategorySecurityPolicy,
		CategoryIdentityPermissions,
		CategoryApprovedSoftware,
		CategoryDeploymentManifest,
		CategoryAgentConfig,
		CategoryToolPermissions,
		CategoryCriticalAppState,
	}
}

// Valid reports whether c is one of the known protected-state categories. An
// unknown category is rejected at validation time rather than silently watched,
// so a typo cannot create an unmonitored class of state.
func (c Category) Valid() bool {
	switch c {
	case CategoryAppConfig, CategoryInfraConfig, CategorySecurityPolicy,
		CategoryIdentityPermissions, CategoryApprovedSoftware,
		CategoryDeploymentManifest, CategoryAgentConfig,
		CategoryToolPermissions, CategoryCriticalAppState:
		return true
	default:
		return false
	}
}

// String returns the category's stable wire label.
func (c Category) String() string { return string(c) }

// Description returns a short human-readable explanation of the category, for
// operator-facing output. It is static text, never derived from watched content.
func (c Category) Description() string {
	switch c {
	case CategoryAppConfig:
		return "application configuration"
	case CategoryInfraConfig:
		return "infrastructure configuration"
	case CategorySecurityPolicy:
		return "security policy content"
	case CategoryIdentityPermissions:
		return "effective identity permissions"
	case CategoryApprovedSoftware:
		return "approved software versions"
	case CategoryDeploymentManifest:
		return "deployment manifests"
	case CategoryAgentConfig:
		return "AI agent configuration"
	case CategoryToolPermissions:
		return "agent tool-permission definitions"
	case CategoryCriticalAppState:
		return "critical application state"
	default:
		return "unknown"
	}
}
