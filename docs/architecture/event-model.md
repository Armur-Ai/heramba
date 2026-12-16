# The canonical event model and its edge projection

Heramba keeps **two** event representations on purpose, and converges all
intelligence on **one** of them.

- `internal/event.Event` — the **data-plane projection**. A flat, minimal
  detection the edge and other inline components emit on the hot path: a decoy
  hit, a crossed classifier threshold, a blocked egress callback. It is cheap to
  produce and cheap to serialize to an alert sink.
- `internal/evidence.SecurityEvent` — the **one canonical intelligence-plane
  event** (H1-EVT-01). Everything that correlates, fuses, or decides reads this
  type. It adds the metadata the intelligence plane needs: a stable ID,
  mandatory provenance, typed references to the entities an observation touches,
  event/action categories, an outcome, a data classification, and correlation /
  policy-version tags.

`event.Event` is the edge-local **projection** of `SecurityEvent`; it is not a
separate model. The projection carries only what the hot path needs, and
`evidence.FromDetection` lifts it into the canonical event when it crosses into
the intelligence plane.

## Field mapping (`event.Event` → `evidence.SecurityEvent`)

| `SecurityEvent` field      | Source on lift (`FromDetection`)                 | Notes |
|----------------------------|--------------------------------------------------|-------|
| `Schema`                   | current `SchemaVersion`                           | migrated on read (H1-EVT-02) |
| `ID`                       | freshly minted time-sortable ID                   | stable dedup via `DedupKey` (H1-EVT-04) |
| `Kind`                     | `Event.Kind`                                       | same vocabulary |
| `Severity`                 | `Event.Severity`                                   | |
| `Stage`                    | `stageForKind(Kind)`                               | a hypothesis dimension, revisable |
| `SourceKey`                | `Event.Source`                                     | **transport key, never an identity** |
| `Target`                   | `Event.Target`                                     | |
| `Confidence`               | `Event.Confidence` (clamped)                       | 1.0 for deception hits |
| `Detail`                   | `Event.Detail`                                     | hostile text, never parsed as instructions |
| `Attributes`               | `Event.Labels`                                     | normalized labels |
| `Provenance.Sensor`        | `sensor` arg (canonical **sensor_id**)             | config-assigned, not self-declared |
| `Provenance.ObservedAt`    | `Event.Time` (canonical **observed_at**)           | |
| `Provenance.RecordedAt`    | ingestion time (canonical **ingested_at**)         | |
| `Provenance.RawRef`        | `rawRef` arg                                        | opaque pointer to raw artifact |

## Canonical fields a richer sensor populates

The flat projection does not carry these; multi-source sensors (auth, identity,
API-gateway, network) set them directly on the `SecurityEvent` via the
`With*` builders:

- `Tenant` — tenant scope (customer sovereignty, invariant 8).
- `SourceType` — producing source class (`http_edge`, `auth`, `network`, …),
  distinct from `Kind`.
- `Refs` — typed **keys** for the entity / session / identity / resource /
  service / environment an observation touches. These are handles a hypothesis
  may link to an owner; they are **never asserted identities** (invariant 5).
- `EventCategory` / `ActionCategory` — normalized domain and action.
- `Outcome` — success / failure / denied / **unknown** (absence of evidence is
  never inferred as success).
- `EvidenceRef` — pointer to a stored supporting record.
- `DataClassification` — drives redaction and retention.
- `CorrelationID` — ties one incident across planes (H1-EVT-09 seam).
- `PolicyVersion` — the policy in force when the event was observed.

## Why keep both

The projection stays small so the edge hot path is fast and the alert wire
format is stable; the canonical event stays rich so correlation and fusion have
everything they need. Lifting happens exactly once, at the plane boundary, which
is also where provenance and (future) redaction are attached.
