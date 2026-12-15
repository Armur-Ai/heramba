# internal/integrity

State-integrity subsystem: fingerprint protected state into signed baselines,
detect drift, separate authorised change from out-of-band mutation, and emit
drift as evidence. See [`docs/state-integrity.md`](../../docs/state-integrity.md)
for the honest scope (a config snapshot is **not** a full system backup).

## Pieces

| File | Responsibility |
|---|---|
| `category.go` | The nine protected-state categories (`Category`). |
| `state.go` | `ProtectedState` — a watched item (category, key, content bytes). |
| `source.go` | `StateSource` — the pluggable, fail-closed "what to watch" seam; `StaticSource`. |
| `manifest.go` | Content hashing + the deterministic baseline `Manifest`. |
| `sign.go` | `Signer` — HMAC sign/verify a baseline; detect tamper (reuses the `tripwire` pattern). |
| `diff.go` | `Diff` a snapshot against a baseline; `Change.Describe` explains exactly what differs. |
| `change.go` | `AuthorizedChange` + the `ChangeAuthorizer` deployment/config hook; `StaticAuthorizer`. |
| `evaluate.go` | Classify each difference as authorised re-baseline vs unauthorised drift. |
| `emit.go` | Emit drift into `internal/evidence` as an Observation + Fact (never an identity claim). |
| `monitor.go` | `Monitor` — event-triggered evaluation, injectable clock, bounded cost, dedup. |
| `run.go` | `Monitor.Run` — periodic evaluation over a caller-supplied tick channel. |

## Usage sketch

```go
signer, _ := integrity.NewSigner(key)
m, _ := integrity.NewMonitor(integrity.Config{
    Sources:    []integrity.StateSource{fileSource, iamSource},
    Authorizer: deployHook,                 // the CI/CD or change-mgmt hook
    Signer:     signer,
    Emitter:    integrity.NewEmitter(store), // evidence store
    MaxBytes:   8 << 20,                      // bounded cost
})
_ = m.Bootstrap(ctx)                          // seal the first baseline

// Event-triggered:
ev, err := m.Check(ctx)                       // err != nil => uncertainty

// Periodic (production):
go m.Run(ctx, time.Tick(5*time.Minute), onResult)
```

## Invariants honoured

- **Observes bytes, never interprets them** (invariant 3): content is hashed,
  not parsed.
- **Drift is an Observation, not an accusation** (invariants 5, 10): no
  hypothesis about identity or intent is ever emitted.
- **Fail closed and honest** (invariant 6): an unreadable source or an
  unreachable authoriser is surfaced as uncertainty, never silent "no drift".
- **Authorised change re-baselines; out-of-band change alarms** (invariant 7):
  legitimate deploys do not generate false drift.
