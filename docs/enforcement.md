# Enforcement adapters & the egress firewall

Heramba's enforcement plane turns the shadow-only decision engine into a real,
kernel-constrained, reversible, auditable path — without ever acting on model
output. Everything here builds on the guardrail kernel (`internal/strategy`): an
external effect is reachable only through a kernel-minted `AuthorizedAction`.

This document covers the enforcement-adapter framework (`internal/enforce`), the
first production adapter (edge rate-restriction), the egress firewall wiring, and
inline blast-radius accounting. It states the security boundaries, the config,
and the limitations honestly.

## The adapter framework (`internal/enforce`)

There are two enforcement shapes, modelled by two contracts:

- **`Adapter`** — a *minted-action* enforcement integration. It **embeds
  `strategy.Executor`**, so its only external-effect methods are the
  kernel-guarded `Enforce`/`Rollback`, reachable only via `strategy.Enforce` /
  `strategy.ReverseAuthorized` on an `AuthorizedAction` the kernel minted. Around
  that seam it adds capability discovery, config validation, least-privilege
  permission declaration, side-effect-free `DryRun` (given an *inert* `Action`,
  never an authorisation), `Status`, post-execution `Verify`, and `Health`. This
  unifies the two seams that pre-existed in the tree — `strategy.Executor` (the
  effect seam) and the `internal/shield` argv-adapter pattern (discovery +
  invoke-and-normalise) — into one contract without rewriting either.
- **`InlineControl`** — an *always-on inline* control (the egress firewall, the
  edge's static rate limiter / tarpit). It applies continuously on the data path
  rather than per minted action, so it has no `Enforce`/`Rollback`/dry-run, but
  it shares the same discovery / config-validation / permission / health surface
  so every mechanism is reasoned about uniformly.

`ContractViolations` is a reusable, side-effect-free checker of the
adapter-independent invariants (honest self-identification, non-empty
capabilities, no invented `Status`/`Verify` records, dry-run honesty); each
adapter's tests call it.

### Partial execution (never a false "contained")

A provider can half-apply an action. An adapter that does so returns a
`*PartialError` naming the applied/pending sub-steps plus a rollback token for
what took effect. `enforce.Apply` maps that to a `Receipt` whose `State` is
`StatePartial` and whose `Contained()` is **false**, so nothing downstream claims
containment, and `enforce.Reverse` can undo exactly the applied part. A caller
must branch on `Receipt.Contained()`, never on `err == nil`. The
`strategy.Engine` is independently conservative: a provider failure leaves the
action `Rejected` (never `Enforced`).

## Production adapter: edge rate-restriction

`EdgeRateLimiter` installs a bounded, expiring, reversible **per-source** rate
cap at the edge by writing into a shared `ratelimit.SourceRestrictor` the edge
consults on its hot path.

- **Kernel-only**: its sole effect path is the embedded `Executor`, so it acts
  only on a kernel-minted action. In OBSERVE/shadow the kernel mints nothing, so
  nothing is installed (observe-safe).
- **Bounded**: it refuses any scope other than a single `source_key`, and any
  action type other than `rate_limit`.
- **Reversible + expiring**: `Rollback` releases the restriction; each entry
  also self-expires at `enforcedAt + Duration` as a backstop beyond the engine's
  `Tick`-driven auto-reversal.
- **Audited**: install and reversal each emit a high-signal event into the
  evidence pipeline.

End to end: submit → kernel authorises → `Enforce` installs → edge throttles that
source → `Verify` confirms the concrete control → `Tick` after expiry
auto-reverses → `Verify` no longer confirms it.

## Egress firewall wiring (`internal/egress` → `serve`)

The callback/SSRF/exfil firewall was built but unwired. It now has three
postures and is wired as the reverse proxy's upstream dialer:

- `ModeOff` — pass-through (disabled).
- `ModeObserve` — **logs-not-blocks**: an out-of-policy host is reported but
  still dialled. This is the OBSERVE-safe default and never alters connectivity.
- `ModeEnforce` — **deny-by-default**: an out-of-policy host is blocked (the
  proxied request fails 502) and a high-signal event is emitted. This is also a
  containment primitive: the allowlist bounds exactly which hosts the protected
  path may reach.

Posture follows runtime mode (off when disabled, observe in OBSERVE, enforce in
PROTECT). The configured upstream host is auto-allowlisted so enabling the
firewall never blocks Heramba from reaching the app it fronts.

## Inline blast-radius accounting

Inline edge effects (static rate limit, tarpit) are applied without minting an
action, for latency. To keep blast-radius accounting complete, they register
their impact through `strategy.InlineBudgetAccountant` against the **same**
`BlastBudget` the kernel uses for minted actions (shared by pointer). Accounting
never changes whether an effect applies — it only counts the impact and surfaces
a `budget=exhausted` breach for escalation. Inline and minted effects therefore
draw down one aggregate cap.

## Security boundaries

- No enforcement acts on model output or attacker-controlled text; every minted
  action crosses the deterministic guardrail kernel, which reads only typed
  fields.
- Adapters hold no broad credentials; they declare least-privilege permissions
  and fail closed when misconfigured or unhealthy.
- OBSERVE is safe by default: the kernel mints nothing, the restrictor stays
  empty, and the firewall logs-not-blocks.

## Configuration

- `egress.enabled` + `egress.allowed_hosts` — arm the firewall (deny-by-default
  in PROTECT, logs-not-blocks in OBSERVE). An empty allowlist in enforce denies
  all outbound (flagged by `config lint`/`doctor`).
- `rate_limit_rps` / `rate_limit_burst` — the rate an enforced per-source
  restriction applies (default 1 req/s, burst 1 when unset).

## Limitations (honest)

- The **live decision loop** that submits authorised actions to the production
  engine from live detections is the decision-engine wiring (H3-DEC-01) and is
  deliberately **not** part of this work; serve lands the mechanism and the
  kernel-guarded executor the loop will use. Until then the restrictor stays
  empty in normal operation.
- Egress policy changes require a restart (like the listen address / TLS); they
  are not hot-reloaded on SIGHUP.
- In a reverse-proxy deployment the firewall governs the connections Heramba
  makes on the app's behalf (upstream dials), not arbitrary outbound the app
  itself makes out-of-band.
- The default blast-radius budget wired in serve has no per-subject cap
  (accounting only); customers configure caps to make it enforce aggregate
  limits.
