# Temporal evidence graph

The temporal evidence graph is Heramba's intelligence-plane structure for
relating what was observed to what is concluded, over time, with every link
auditable. It is a primary differentiator (brief §10): cross-identity campaign
correlation and dependency-aware evidence fusion both rest on it.

It lives in `internal/evidencegraph` and is deliberately **not** a second graph
engine. It wraps the existing `internal/campaign.Graph` (typed nodes +
`evidence.Relationship` edges) for adjacency and adds the richer vocabulary,
the provenance enforcement, the evidence-dependency DAG, retraction, the
explainability trace, and the wired asset/attack-path layer.

## Entities and relationships

**Entities** (node kinds): `identity`, `session`, `resource`, `service`,
`workload`, `observation`, `finding`, `hypothesis`, `action`, `incident`.
`session` and `observation` reconcile with the campaign graph's existing
session/event nodes rather than duplicating them.

**Relationships** (edge kinds, added to `evidence.RelKind`):

| Kind | Meaning | Evidence class |
|---|---|---|
| `observed_access` | a session/identity accessed a resource | observed |
| `authentication` | a session's identity was established by an auth event | observed |
| `ownership` | identity owns a resource/service (authoritative config) | observed |
| `policy_violation` | an observation/action violates an invariant | observed |
| `evidence_dependency` | a conclusion rests on an observation (the fusion DAG) | observed |
| `action_association` | an action responds to a finding/incident | observed |
| `shared_resource` | two entities touched a common resource | **inference** |
| `temporal_association` | two entities co-occurred in a time window | **inference** |

## Invariants encoded (not just documented)

- **Every edge is evidence, not fact.** `Graph.AddEdge` rejects an edge with no
  provenance (`ErrNoProvenance`) or a dangling endpoint (`ErrUnknownEndpoint`).
  Provenance stays optional on the bare `evidence.Relationship` so the campaign
  graph's intra-session edges keep validating; presence is enforced at the
  evidence-graph boundary. (H2-GRAPH-02)
- **Temporal proximity ≠ causation.** `AddTemporalAssociation` refuses a
  certainty claim (`ErrCausationClaim`) and caps confidence below 1.0; the edge
  always classifies as inference.
- **Similarity ≠ common ownership.** `AddSharedResource` records similarity as
  inference only; `AddOwnership` rejects any ownership edge sourced from a
  correlation sensor (`ErrInferredOwnership`); `HasOwnership` counts only
  authoritative ownership edges.

## Incremental updates and bounded growth

Updates are incremental — nodes and edges are added one at a time, never
rebuilt. `Bounds{MaxNodes, TTL}` caps growth: compaction evicts the
least-recently-inserted nodes once `MaxNodes` is exceeded (FIFO for a stream of
fresh IDs), and `Sweep(cutoff)` drops nodes past the retention window. A
sustained synthetic event stream therefore reaches a bounded steady state, and
all access is serialized behind one lock so concurrent updates are race-free
(verified under `-race`). (H2-GRAPH-03)

## Evidence-dependency DAG and fusion

`AddDependency(conclusion, dependsOn, …)` records that a conclusion rests on an
observation (or a lower-level conclusion), rejecting any edge that would make
the dependency structure cyclic. `RootObservations` walks the DAG transitively
to the observations a conclusion ultimately rests on; `SharedRoots(a, b)`
intersects two conclusions' roots. A non-empty intersection means the two are
**not** independent confirmations — the signal fusion (stream FUSE) needs to
avoid double-counting. (H2-GRAPH-04)

## Retraction and contradiction

`Retract(observation, reason)` invalidates an observation and walks the
dependency DAG upward to every dependent conclusion. For each registered
hypothesis it records a `contradicts` edge from the retracted observation and
demotes it:

- **withdraw** (reject) when every root it rested on is retracted;
- **revise** (pull confidence down, stay open) when valid roots remain.

Demotion is honest: absence of evidence lowers a conclusion, it never silently
deletes it. (H2-GRAPH-05)

## Query and explainability

`SupportingSubgraph(root)` reconstructs the support chain behind a conclusion
by walking supporting edges inward and evidence-dependency edges outward to the
root observations, returning a deterministic node/edge set with confidences.
`Explain(root)` renders it as a provenance-honest trace answering "why is this
an incident?": it marks each link observed vs inferred, shows hypothesis
confidence/uncertainty/status, and flags retracted observations so nothing
inferred reads as proven. (H2-GRAPH-06)

## Asset / attack-path layer

`AttachAssetGraph` wires the existing `internal/assetgraph` in as the
asset/attack-path layer. `LinkResourceToAsset` maps observed resources to asset
nodes, and `AttackPathFromResource` runs assetgraph's defender-side crown-jewel
pathing from observed activity (a hypothesis about reachable value, never a
claim a route was taken).

The realm separation is preserved verbatim. `ExportAdversaryView` emits only
the **synthetic** asset topology and routes it through
`assetgraph.WriteAdversaryView`, which **fails closed** on a `Real` graph. The
defender's evidence plane (observations, hypotheses, confidences) is never
exposed outward, and a Real asset layer cannot be exported — the call returns
`assetgraph.ErrRealGraphExposure` and writes nothing. (H2-GRAPH-08)

## Limitations

- Compaction can evict observation nodes a hypothesis still depends on; the
  dependent-hypothesis staleness surfacing on retention loss (H1-EVT-05) is
  tracked separately. Retraction, not eviction, is the path that demotes
  conclusions honestly.
- Confidences on edges are heuristic weights, not calibrated probabilities;
  calibration is stream FUSE's job (H2-FUSE-07) and is not claimed here.
- The graph is in-memory; durable persistence follows the storage ADR
  (H0-ADR-04), not this MVP.
