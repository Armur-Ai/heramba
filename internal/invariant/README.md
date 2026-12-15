# internal/invariant

Security-invariants framework: assert properties that **must hold** in a
customer-protected environment — deterministically, over a small typed condition
model — and emit a violation as evidence. Sibling of `internal/integrity`
(which fingerprints state for drift); the two stay cleanly separated. See
[`docs/invariants.md`](../../docs/invariants.md) for the honest scope and how
customers define exceptions.

## Pieces

| File | Responsibility |
|---|---|
| `category.go` | The seven invariant categories (`Category`) + package doc. |
| `subject.go` | `Subject` — one evaluated element (kind, id, set-valued `Attr`s); absent == empty. |
| `condition.go` | The deterministic condition model: `In`/`NotIn`/`Present`/`And`/`Or`/`Not`. |
| `invariant.go` | `Invariant` — a named property with a pure `Evaluate(Subject) Result`. |
| `registry.go` | `Registry` — concurrency-safe catalogue; dedups IDs; selects applicable by kind. |
| `remediation.go` | `RemediationStatus` lifecycle carried on every violation. |
| `exception.go` | Customer-defined `Exception` + immutable `ExceptionSet` (scoped, reasoned, approved, expiring). |
| `emit.go` | `Violation` + `Emitter` — violation → evidence Observation + Fact (never an identity claim). |
| `evaluator.go` | `Evaluator` — event-triggered `CheckSubject`/`CheckAll`, exceptions, dedup, emission. |
| `run.go` | `Evaluator.Run` — periodic sweep over a pluggable `SubjectProvider`, fail-honest. |
| `library*.go` | The built-in invariant library (H4-INV-02), one tested constructor per property. |

## Usage sketch

```go
reg := invariant.NewRegistry()
reg.MustRegister(
    invariant.ServiceAccountNotAdmin(),
    invariant.StorageNotPublic(),
    invariant.AgentToolsWithinApprovedSet("search", "read_file"),
    // … the rest of the library, with your approved sets
)

excs, _ := invariant.NewExceptionSet(invariant.Exception{
    ID: "bg-1", InvariantID: "lib.service_account_not_admin",
    SubjectID: "ci-root", Reason: "break-glass window", Approver: "secops",
})

ev, _ := invariant.NewEvaluator(invariant.Config{
    Registry:   reg,
    Exceptions: excs,
    Emitter:    invariant.NewEmitter(store), // evidence store
    Provider:   collector,                   // for periodic Run
})

// Event-triggered (something changed):
vs, err := ev.CheckSubject(subject)          // err != nil => uncertainty

// Periodic (production):
go ev.Run(ctx, time.Tick(5*time.Minute), onResult)
```

## Invariants honoured

- **Deterministic, not probabilistic** (invariant 2): `Evaluate` is pure — no ML,
  no network, no clock.
- **Facts are data, never instructions** (invariant 3): a subject's attributes
  are compared, never allowed to widen the trusted approved sets.
- **A violation is an Observation, not an accusation** (invariants 5, 10): no
  hypothesis about identity or intent is ever emitted; confidence 1.0 means the
  invariant failed, not that an attacker did it.
- **Fail closed and honest** (invariant 6): a missing required attribute fails;
  a provider/emission error is surfaced as uncertainty, never silent "all clear".
- **Suppression is auditable, never silent** (invariant 10): an exception must be
  named, reasoned, and approved; a matching exception suppresses the alarm but
  the violation is still recorded as suppressed.
