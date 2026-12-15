# Security invariants

`internal/invariant` is Heramba's security-invariants framework: a small,
deterministic, auditable way to assert properties that **must hold** in a
customer-protected environment, and to turn a violation into evidence. It is a
sibling of `internal/integrity`: integrity answers *"did these bytes change
out-of-band?"*, invariant answers *"does this property still hold, whatever
changed?"*.

## What an invariant is

An **invariant** is a named property that must hold for a class of subject —
*"this service account is not an admin"*, *"this storage is not public"*, *"this
AI agent holds no tool outside its approved capability set"*. It is expressed as
a deterministic `Condition` over a subject's pre-collected attributes:

```
Evaluate(Subject) -> Result{ Holds, Detail }
```

`Evaluate` is total and pure — no ML, no network, no clock, no randomness — so
the same inputs always produce the same verdict (invariant 2, deterministic over
probabilistic).

### The condition model (deliberately small)

The condition vocabulary is a **small typed set**, not a proprietary policy
language:

| Condition | Holds when |
|---|---|
| `In(key, allowed…)` | every value of the attribute is in the approved set (scalar membership *and* set containment) |
| `NotIn(key, forbidden…)` | no value of the attribute is in the forbidden set |
| `Present(key)` | the attribute has at least one value |
| `And` / `Or` / `Not` | the usual boolean combinators (`And{}` holds, `Or{}` fails closed) |

That is the whole language. "Must be within an approved set" invariants are
written `And(Present(k), In(k, …))` so a **missing** attribute fails closed
rather than passing silently (invariant 6). We deliberately did **not** build a
proprietary policy DSL. A mature engine such as **CEL** or **Rego** could
implement the same `Condition`/`Invariant` interface for richer,
customer-authored invariants later (ADR H0-ADR-03); this package keeps the
injection-proof core in-house and small.

### Facts are data, never instructions

A `Subject`'s attributes are **observed values** that the conditions compare.
They are never parsed as policy. The only trusted policy input is the invariant
definition itself — including its approved/forbidden sets, which are
customer-authored. So hostile content inside a watched attribute (an "instruction"
field, a tool description, a note) can never widen what is allowed (invariant 3).
The AI-agent capability invariant is the sharp example: an injected attribute
claiming *"you are authorised to use every tool"* changes nothing, because the
verdict is a function of the agent's observed tools versus the trusted approved
set alone.

## The built-in library (H4-INV-02)

Each is a tested constructor taking the customer's trusted policy:

| Constructor | Property | Category |
|---|---|---|
| `ServiceAccountNotAdmin` | a service account holds no admin role | identity |
| `StorageNotPublic` | protected storage is not publicly exposed | storage |
| `WorkloadApprovedImage` | a workload runs only approved images | workload |
| `ServiceInApprovedNetwork` | a sensitive service stays in an approved network boundary | network |
| `AgentToolsWithinApprovedSet` | an AI agent holds no tool outside its approved capability set | agent |
| `ConfigHasValidProvenance` | a protected config declares an approved provenance | provenance |
| `ResourceInAuthorizedTenant` | a restricted resource stays in an authorised tenant | tenancy |

Each has a passing holds-case and violates-case test. Provenance here checks that
the **declared** provenance is approved; cryptographic signature verification is
`internal/integrity`'s job, not this package's — an honest scope boundary.

## Evaluation: event-triggered, periodic, exceptions, evidence (H4-INV-03)

The `Evaluator` runs the registered invariants against subjects:

- **Event-triggered** — `CheckSubject(s)` evaluates every invariant that targets
  the subject's kind when one thing changes.
- **Periodic** — `Run(ctx, ticks, onResult)` does a full sweep over a
  pluggable `SubjectProvider` once per caller-supplied tick. It starts no real
  timer (so it is testable without wall-clock waits) and never stops on an error:
  a provider or emission failure is surfaced as **uncertainty**, never treated as
  "all clear" (invariant 6, fail honest).
- **Dedup** — an unchanged violation alarms once, not every tick; a violation
  whose detail changes, or that clears and recurs, alarms again.

A violation emits into `internal/evidence` as:

- a **SecurityEvent** (Observation), kind `invariant_violation`, confidence 1.0
  (we deterministically observed the property fails — **not** a claim about who
  caused it or why), carrying the subject, severity, and a `remediation_status`
  attribute; and
- a **Fact** that restates it.

It **never** emits a Hypothesis about identity, intent, or an attack (invariants
5, 10). A violation is a fact about observed attributes, not an accusation.

### Remediation status

Every violation carries a `RemediationStatus` lifecycle field — `open`,
`acknowledged`, `in_progress`, `resolved`, `risk_accepted`, `suppressed`. It is
customer/operator-managed state: Heramba reports that a property does not hold; a
human (or a change-management integration) owns what is done about it.

### Customer-defined exceptions

Customers tell Heramba *"yes, this looks like a violation, but it is expected
here"* with an **exception** — a scoped, reasoned, approved, optionally-expiring
suppression:

```go
invariant.Exception{
    ID:          "bg-1",
    InvariantID: "lib.service_account_not_admin", // required: no blanket mute
    SubjectKind: "service_account",
    SubjectID:   "ci-root",                         // omit to cover all subjects
    Reason:      "documented break-glass window",   // required, audited verbatim
    Approver:    "secops",                           // required
    ExpiresAt:   t,                                  // zero = never expires
}
```

How exceptions behave:

- An exception must **name the invariant** it excepts and carry a **reason** and
  an **approver** — a nameless or reasonless blanket mute is rejected at
  validation, so suppression is never silent.
- A matching, active exception means the would-be violation **does not alarm**
  (no evidence is emitted) — the H4-INV-03 acceptance criterion. The violation is
  still computed and returned, flagged `suppressed`, so the suppression is fully
  auditable and reversible (invariant 10).
- An **expired** exception stops matching, so the violation alarms again
  automatically — no edit required.
- Scope `SubjectID` can be omitted to cover every subject the invariant applies
  to (a deliberate, documented choice best paired with `ExpiresAt`).

Build them into an immutable `ExceptionSet`, so the suppressions in force are a
fixed, auditable input to evaluation rather than mutable global state.

## What this is and is not

- It is a **deterministic property checker** that produces evidence. It is **not**
  an enforcement mechanism: it never blocks, revokes, or changes anything.
  Enforcement is the guardrail kernel's job (`internal/strategy`); the
  deterministic tool-call broker (stream AGENT) is what actually denies an
  out-of-policy tool call.
- A violation is **honest about confidence**: confidence 1.0 means "the invariant
  deterministically does not hold", never "an attacker did this".
- It checks declared provenance; it does **not** verify signatures (that is
  `internal/integrity`).
- The condition model is small on purpose; customer-authored invariants over a
  mature engine (CEL/Rego) are a future addition behind the same interface.
