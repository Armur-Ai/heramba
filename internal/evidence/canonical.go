package evidence

// Canonical event vocabulary (H1-EVT-01).
//
// The intelligence plane converges on ONE canonical SecurityEvent. Its core
// (ID, kind, severity, stage, source key, provenance) was already here; this
// file adds the richer canonical field set the roadmap documents — tenant,
// typed references to the entities an event touches, event/action categories, an
// outcome, data classification, correlation and policy-version tags — all
// optional so existing producers keep working while new ones can populate the
// full model.
//
// Two invariants are preserved in how these are typed:
//
//   - References are *keys*, never identities-as-fact. An entity/identity ref is
//     an opaque handle a hypothesis may link to a source; it is never asserted to
//     be a particular person or tool (invariant 5, IP≠identity).
//   - A producer cannot self-assign a privileged classification or trust; those
//     come from the sensor's config-assigned trust level, enforced elsewhere
//     (H1-EVT-06). The fields here are descriptive, not authoritative.

// EventCategory is the domain an observation belongs to — coarse enough to route
// and correlate across sensors, never a verdict.
type EventCategory string

const (
	CatUnknown        EventCategory = ""
	CatNetwork        EventCategory = "network"
	CatApplication    EventCategory = "application"
	CatAuthentication EventCategory = "authentication"
	CatIdentity       EventCategory = "identity"
	CatDeception      EventCategory = "deception"
	CatIntegrity      EventCategory = "integrity"
	CatEgress         EventCategory = "egress"
	CatConfiguration  EventCategory = "configuration"
)

// ActionCategory is what was attempted/observed, normalized across sources.
type ActionCategory string

const (
	ActUnknown  ActionCategory = ""
	ActRead     ActionCategory = "read"
	ActWrite    ActionCategory = "write"
	ActProbe    ActionCategory = "probe"
	ActAuth     ActionCategory = "auth_attempt"
	ActCallback ActionCategory = "callback"
	ActAccess   ActionCategory = "access"
	ActModify   ActionCategory = "modify"
	ActExec     ActionCategory = "execute"
)

// Outcome is the result of the observed action. Unknown is honest: we do not
// infer success from the absence of evidence.
type Outcome string

const (
	OutcomeUnknown Outcome = ""
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
	OutcomeDenied  Outcome = "denied"
)

// DataClass is the sensitivity classification of the data an event carries, used
// to drive redaction and retention. It is deliberately a string so external
// classification schemes can map onto it without a code change.
type DataClass string

const (
	ClassUnclassified DataClass = ""
	ClassPublic       DataClass = "public"
	ClassInternal     DataClass = "internal"
	ClassConfidential DataClass = "confidential"
	ClassRestricted   DataClass = "restricted" // PII / credentials — metadata-only by default
)

// Refs are the typed, opaque references an event touches. Each is a *key* a
// hypothesis may later link to an identity or owner — never an asserted identity.
// Keeping them distinct (rather than one overloaded "source") stops the engine
// from collapsing an authenticated user, a session, a workload, and a transport
// address into a single mushy "source" (the IP≠identity discipline, H1-BEH-01).
type Refs struct {
	Entity      string `json:"entity,omitempty"`
	Session     string `json:"session,omitempty"`
	Identity    string `json:"identity,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Service     string `json:"service,omitempty"`
	Environment string `json:"environment,omitempty"`
}

// Empty reports whether no reference is set.
func (r Refs) Empty() bool {
	return r == Refs{}
}
