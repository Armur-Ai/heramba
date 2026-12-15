# State integrity & drift

`internal/integrity` fingerprints the customer-controlled state that must not
change out-of-band, seals it into signed baselines, and reports drift from those
baselines as evidence. It closes the audit's clearest gap: integrity/drift was
absent (capability area G).

## What it is

A **baseline** is a signed manifest of cryptographic fingerprints — one
SHA-256 per watched item — sealed with an HMAC key (the same proven pattern as
`internal/tripwire`). A baseline is therefore self-describing and verifiable:
tamper with any entry, add one, or remove one, and verification fails without
consulting the originals.

**Drift** is the difference between a fresh snapshot and the baseline. Each
difference is classified as either an **authorised change** (covered by an
active authorisation from the deployment/config-management hook — it
re-baselines, silently and versioned) or **unauthorised drift** (an out-of-band
mutation — it raises evidence).

### Protected-state categories

Nine closed categories (`integrity.Category`): application config, infrastructure
config, security policies, identity permissions, approved software versions,
deployment manifests, agent config, agent tool-permission definitions, and
critical application state. What to watch inside each is configurable through the
pluggable `StateSource` interface; production sources (file, Kubernetes, IAM,
agent-allowlist adapters) implement it, tests use `StaticSource`.

### How drift becomes evidence

Unauthorised drift is emitted into `internal/evidence` as:

- a **SecurityEvent** (Observation), kind `integrity_drift`, whose detail states
  *exactly* what differs — which item, old→new hash, old→new size — and
- a **Fact** that restates that observation.

Both say only what changed. The subsystem **never** emits a Hypothesis claiming
who changed it, that an attacker did it, or that an attack occurred. A drift is a
cryptographic fact about bytes, not evidence of identity or intent. Confidence
1.0 on the observation means "we deterministically observed the hashes differ",
not "this is malicious".

### Evaluation model

Evaluation is both **event-triggered** (`Monitor.Check`, call it on an external
signal) and **periodic** (`Monitor.Run` with a caller-supplied tick channel —
the Monitor starts no real timer, so periodic behaviour is testable without
wall-clock waits). The clock is injectable. Cost is bounded by configurable
`MaxEntries` / `MaxBytes`; exceeding a bound fails the evaluation honestly rather
than silently hashing a subset. Repeated identical drift is de-duplicated so a
periodic monitor does not re-alarm on an unchanged difference.

## What it does NOT cover

This is **not** a backup system, and a baseline is **not** a snapshot of your
data:

- **A config snapshot is not a full system backup.** The subsystem stores
  *fingerprints*, not content. It can tell you that a file, manifest, or
  permission set changed; it cannot restore the previous version, because it
  never kept it. Recovery is a separate concern (stream REC / CKPT) and should
  integrate with your existing backup/recovery infrastructure.
- **It does not prove who or what caused a change.** A detected difference is an
  observation. Attribution, causation, and intent are explicitly out of scope and
  are never asserted (invariants 5 and 10).
- **It only sees what a `StateSource` exposes.** A change to state no source
  watches is invisible. A source that cannot read its backing store returns an
  error, which is surfaced as uncertainty — never treated as "no drift"
  (fail-closed, invariant 6).
- **It does not interpret watched content.** Watched bytes are hashed, never
  parsed as instructions, so hostile content inside a watched config cannot steer
  the subsystem (invariant 3).
- **A valid signature proves integrity of the record, not truth of the world.**
  It means "this baseline is the one we sealed", not "this state is good".
- **Authorisation is only as good as the hook.** If the deployment/config hook is
  mis-scoped (e.g. a category-wide authorisation left open), legitimate-looking
  drift can re-baseline. Scope authorisations narrowly and time-bound them.

## Security boundaries

- The HMAC signing key is a secret: anyone holding it can forge a baseline. Keep
  it scoped and out of the watched state.
- The subsystem holds no infrastructure credentials and performs no enforcement;
  it only observes and emits evidence. Acting on drift is a decision-engine
  concern that routes through the guardrail kernel (stream KERN/DEC).
