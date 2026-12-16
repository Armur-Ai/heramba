// Package behavior is Heramba's stateful behavioural-intelligence foundation. It
// turns the canonical event stream into per-entity behavioural summaries using
// deterministic baseline methods (counts, rates, sets, EWMA — no ML), and
// produces explainable anomalies that always carry a benign alternative.
//
// It builds on the campaign layer (sessions, actors, fingerprints) and the
// evidence plane (SecurityEvent, Hypothesis), and it holds the same cardinal
// rule: an IP address is a transport key, never an identity. A behavioural
// entity is derived from the strongest identity signal available — an
// authenticated subject, a service account, an AI-agent id, a session — and only
// falls back to a transport source key for an otherwise-unidentifiable external
// client, where the derivation is explicitly marked weak.
package behavior

import (
	"strings"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// EntityKind enumerates the kinds of actor whose behaviour Heramba summarises.
// Distinct kinds are never collapsed together, and none is ever equated with an
// IP (invariant 5).
type EntityKind int

const (
	EntityUnknown        EntityKind = iota
	EntityUser                      // authenticated human user
	EntityServiceAccount            // non-human service identity
	EntityAPIClient                 // identified API consumer (key/client id)
	EntitySession                   // a session with no stronger identity yet
	EntityWorkload                  // a workload / service instance
	EntityAIAgent                   // an authorised AI agent
	EntityExternalClient            // unidentified external client (transport-keyed, weak)
)

func (k EntityKind) String() string {
	switch k {
	case EntityUser:
		return "user"
	case EntityServiceAccount:
		return "service_account"
	case EntityAPIClient:
		return "api_client"
	case EntitySession:
		return "session"
	case EntityWorkload:
		return "workload"
	case EntityAIAgent:
		return "ai_agent"
	case EntityExternalClient:
		return "external_client"
	default:
		return "unknown"
	}
}

// EntityID is the resolved, stable key for a behavioural entity plus the kind of
// actor it represents. Weak is true when the key had to be derived from the
// transport source alone (no auth/session/identity signal) — so downstream logic
// knows the identity is a weak, IP-shaped corroboration, never a firm identity.
type EntityID struct {
	Kind EntityKind `json:"kind"`
	Key  string     `json:"key"`
	Weak bool       `json:"weak"`
}

// String renders a namespaced key ("user:alice", "ai_agent:planner-7",
// "external_client:203.0.113.4~weak") so distinct kinds never share a key space.
func (e EntityID) String() string {
	s := e.Kind.String() + ":" + e.Key
	if e.Weak {
		s += "~weak"
	}
	return s
}

// Resolve derives the behavioural entity for a canonical event from the
// strongest identity signal present, in priority order:
//
//	identity ref > api-client > ai-agent > service > workload > session > transport
//
// The caller may hint the identity kind via the "identity_kind" attribute
// ("user", "service_account", "api_client", "ai_agent"); absent a hint, an
// identity ref defaults to a user. Only when no identity, service, workload, or
// session signal exists does Resolve fall back to the transport source key, and
// then it marks the result Weak. An event with no usable key at all resolves to
// an empty, unknown entity (the caller skips it rather than inventing one).
func Resolve(e evidence.SecurityEvent) EntityID {
	r := e.Refs
	hint := strings.ToLower(strings.TrimSpace(e.Attributes["identity_kind"]))

	if r.Identity != "" {
		return EntityID{Kind: kindFromHint(hint, EntityUser), Key: r.Identity}
	}
	if r.Service != "" {
		// A service ref is a workload unless hinted as a service account.
		k := EntityWorkload
		if hint == "service_account" {
			k = EntityServiceAccount
		}
		return EntityID{Kind: k, Key: r.Service}
	}
	if r.Entity != "" {
		return EntityID{Kind: kindFromHint(hint, EntityUnknown), Key: r.Entity}
	}
	if r.Session != "" {
		return EntityID{Kind: EntitySession, Key: r.Session}
	}
	if e.SourceKey != "" {
		// No identity signal: fall back to the transport key, explicitly weak.
		return EntityID{Kind: EntityExternalClient, Key: e.SourceKey, Weak: true}
	}
	return EntityID{Kind: EntityUnknown}
}

func kindFromHint(hint string, def EntityKind) EntityKind {
	switch hint {
	case "user":
		return EntityUser
	case "service_account":
		return EntityServiceAccount
	case "api_client":
		return EntityAPIClient
	case "ai_agent":
		return EntityAIAgent
	case "workload":
		return EntityWorkload
	default:
		return def
	}
}

// Valid reports whether the entity has a usable key.
func (e EntityID) Valid() bool { return e.Key != "" && e.Kind != EntityUnknown }
