package invariant

import "github.com/Armur-Ai/heramba/internal/event"

// AgentToolsWithinApprovedSet asserts that an AI agent holds no tool outside its
// approved capability set: every tool the agent currently has must be in the
// customer-approved set. An agent that acquires a tool beyond its approved set —
// capability drift, whether from a misconfiguration, a compromised control
// plane, or a successful prompt injection that added a tool — violates it (ties
// stream AGENT, H5-AGENT-04).
//
// The approved set is trusted customer policy; the agent's current tools are
// observed data. Because the condition only ever compares observed tools
// against the trusted approved set, no content carried on the agent subject —
// including anything resembling an instruction — can widen what is allowed
// (invariant 2/3). Enforcement of a tool call is the job of the deterministic
// broker (H5-AGENT-03); this invariant is the standing property that detects
// the drift and turns it into evidence.
//
// Holds: an agent all of whose tools are approved (or that holds no tools).
// Violates: an agent holding any tool outside the approved set.
func AgentToolsWithinApprovedSet(approvedTools ...string) Invariant {
	return MustNew(
		"lib.agent_tools_within_approved_set",
		"AI agent holds no tool outside its approved capability set",
		CategoryAgent, KindAgent, event.SeverityHigh,
		In(AttrTools, approvedTools...),
	).WithDescription("an AI agent must not acquire tools outside its approved capability set")
}
