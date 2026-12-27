<div align="center">

# Heramba: FREE ARTEX Defense Against Autonomous AI Attacks

<img src="docs/assets/hero.jpg" alt="Heramba — free ARTEX defense and AI agent honeypot: active-deception defense for the app and API layer: trap autonomous attackers in deception before they find anything real" width="100%">

<p>
  <img alt="status" src="https://img.shields.io/badge/status-pre--release-f5b35a">
  <img alt="go" src="https://img.shields.io/badge/go-%E2%89%A5%201.25-00ADD8">
  <img alt="license" src="https://img.shields.io/badge/license-FSL--1.1--ALv2-3ddc97">
  <img alt="mode" src="https://img.shields.io/badge/default-observe%20(safe)-3ddc97">
  <img alt="detection" src="https://img.shields.io/badge/deception-zero%20false%20positive-3ddc97">
</p>

**Detect, trap and slow down AI agent attacks on your web apps and APIs.**
A self-hosted AI honeypot, deception proxy and tarpit in one Go binary.

</div>

**Looking for an open source ARTEX defense?** Heramba is **free to self-host** in
front of your own apps, and all of the engine's code is public. It is built for
**ARTEX-style attacks**, where autonomous AI agents map your site, probe for
secrets and retry at machine speed. Heramba plants decoy endpoints and canary
tokens in their path, so the agent's own reconnaissance gives it away.

- **ARTEX detection:** decoy hits, canary tokens and behavioral scoring, with alerts to Splunk, Datadog, Elasticsearch or syslog
- **AI agent honeypot:** fake `.env`, `.git`, AWS credential and admin paths that real users never request
- **Slow the attack down:** tarpits, fabricated leads and rate limits that burn an agent's time and budget

**[How to detect and stop ARTEX attacks →](docs/artex-defense.md)** · **[Quickstart →](#quickstart)**

<sub>License: source-available under FSL-1.1-ALv2. Each release becomes Apache-2.0 open source after two years. [Details](#contributing--license)</sub>

---

> **Status: pre-release.** The engine's core is real and tested (see *What's
> shipped* below), but this is early. **Observe mode is safe to run in front of
> production** — it only watches. Every feature here is honestly marked
> *shipped* or *planned*; nothing claims a defense it doesn't have.

## At a glance

| | |
|---|---|
| 🪤 **Deception surface** | decoy endpoints + cryptographic canary tokens — a hit is an attacker, **zero false positives** |
| 🤖 **Agentic-traffic classifier** | deterministic, explainable signals score how automated a source is — **no LLM on the hot path** |
| 🙈 **Signal denial** | strip fingerprinting headers + timing jitter so automated oracles lose their ground truth |
| 🧲 **Counter-agent lures** | inject fabricated leads for flagged AI agents — the fake paths become decoys, the key a canary |
| 🪝 **Trip-wires & tarpits** | `heramba trap`: signed trip-URLs confirm an attacker, then sink it in an escalating tarpit, an endless labyrinth, and watermarked poison — see [docs/active-defense.md](docs/active-defense.md) |
| 🚧 **Egress firewall + rate limit** | deny-by-default outbound (cut SSRF/OOB/exfil) and throttle abusive sources |
| 🛡️ **Observe-first** | detection-only by default; inline **protect** is explicit opt-in |
| 📊 **Live dashboards** | a world-class terminal UI (`heramba watch`) and a dark enterprise web console (`heramba dashboard`) over the same stream |

<div align="center">

**`heramba watch` — the live "you're being attacked right now" dashboard**

<img src="demo/assets/watch.gif" alt="heramba watch — live attack dashboard: sources clustering into a swarm, decoy and canary hits streaming, egress callbacks blocked" width="100%">

</div>

## Why autonomous AI attacks need a different defense

<img src="docs/assets/positioning.svg" alt="Defense for the age of autonomous offense: WAF and EDR vs Heramba" width="100%">

Offense is going autonomous. Agentic attack tools enumerate your surface, chain
weaknesses, and exfiltrate **without a human in the loop** — fast, tireless, and
relentless at probing. Signature WAFs answer with payload matching and drown you
in false positives; EDR watches hosts, not your app's business logic.

Heramba takes the other road. It sits at the edge and:

- **plants deception** — decoy endpoints and canary tokens that *no legitimate
  client ever touches*, so a hit is an attacker with **zero false positives**;
- **denies signal** — strips fingerprinting headers and blunts timing oracles,
  so automated tooling loses the clean ground truth it depends on;
- **spots the robot** — scores how agentic a source looks from transparent,
  deterministic behavioral signals (no LLM on the hot path).

Autonomous attackers are *especially* vulnerable to this: they enumerate
aggressively and walk straight into the decoys.

## Quickstart

```bash
go install github.com/Armur-Ai/heramba/cmd/heramba@latest   # or: make build

heramba config init          # writes a commented .heramba.yml (observe mode)
heramba doctor               # advisory readiness check
heramba serve                # run the edge in front of your app
heramba watch                # live attack dashboard (TUI) over the event stream
heramba dashboard            # dark enterprise web dashboard (browser) over the same stream
```

Prefer a browser? `heramba dashboard` serves a dark, enterprise SOC console
(threat gauge, events-over-time, by-kind/severity charts, live feed, coordinated-
swarm panel, decoy heat-map) over the same event stream — or `heramba dashboard
--demo` to explore it against a synthetic attack with no edge running. Both the
terminal UI and the web console are covered in [docs/dashboards.md](docs/dashboards.md);
the active-defense trap is in [docs/active-defense.md](docs/active-defense.md).

Point your ingress at Heramba's `listen` address; it forwards real traffic to
your `upstream` untouched (observe mode) and logs detections. Probe a decoy and
watch it fire:

```console
$ heramba serve --listen 127.0.0.1:8080 &
$ curl -s -o /dev/null http://127.0.0.1:8080/.env
[02:01:38] high decoy_hit src=127.0.0.1 target="/.env" conf=1.00 GET /.env — decoy (environment/secret file probe)
```

## How it works

Every request flows through the edge runtime: **classify** the source →
**deception** check (decoys/canaries) → **signal denial** (protect mode) →
**reverse proxy** to your app. Outbound, an **egress firewall** (protect mode)
enforces a deny-by-default allowlist.

<img src="docs/assets/pipeline.svg" alt="Per-request detection pipeline" width="100%">

### Observe vs protect

Observe is the safe default and **never alters legitimate traffic** — so you can
run it in front of production and measure before enabling any inline behavior.

<img src="docs/assets/modes.svg" alt="Observe vs protect capability comparison" width="100%">

| | observe (default) | protect (opt-in) |
|---|---|---|
| classify + detect | ✅ | ✅ |
| serve decoys / canaries | ✅ | ✅ |
| rewrite real responses | ❌ passthrough | ✅ normalize |
| tarpit flagged sources | ❌ | ✅ |
| egress firewall | ❌ | ✅ |

See the full [architecture](docs/architecture.md). Beyond the edge, Heramba is
organized into four planes — data, intelligence, adaptive-defense, research:

<img src="docs/assets/four-planes.svg" alt="Heramba four-plane architecture" width="100%">

Detections flow up into an evidence model that keeps **what was observed**
(sessions) distinct from **what is inferred** (actors, campaigns):

<img src="docs/assets/intelligence-pipeline.svg" alt="Intelligence pipeline: observed vs inferred" width="100%">

Full write-up: [the four planes](docs/architecture/planes.md).

## The Armur defensive suite — Heramba in the middle

Just as **[Pentest-Swarm](https://github.com/Armur-Ai/Pentest-Swarm-AI)** is the centrepiece
of Armur's *offensive* tooling, **Heramba is the centrepiece of the defense.** The edge runtime
above is only half the story: Heramba also orchestrates a family of **independent, standalone
scanners** — the things an attacker drops *behind* your perimeter — through its `shield`
subcommand. Each tool ships and runs on its own; Heramba composes them into one defensive sweep.

<img src="docs/assets/adaptive-defence-architecture.png" alt="Heramba adaptive-defence architecture — the edge runtime (classify, deceive, deny signal, proxy to upstream) guards live traffic with observe-by-default and protect opt-in, backed by the intelligence, adaptive-defence, and research planes plus a deny-by-default egress firewall; heramba shield runs the standalone scanners (agat, byakugan, sharingan, skillscan) over files and folds their verdicts into one report" width="100%">

| Tool | Catches | Status |
|---|---|---|
| **[agat](https://github.com/Armur-Ai/agat)** | polymorphic / metamorphic / AI-rewritten malware by *what it is*, offline | wired — `heramba shield` runs it when present |
| **[byakugan](https://github.com/Armur-Ai/byakugan)** | code-execution backdoors inside ML model artifacts (`.pt`/`.pkl`/`.h5`/…) | adapter ready; engine in design preview |
| **[sharingan](https://github.com/Armur-Ai/sharingan)** | hidden weights, smuggled runtimes, self-contained agent loops on a host/image | adapter ready; engine in design preview |
| **skillscan** | unsafe Claude skills before they run | planned |

The invocation seam is **fail-honest**: when a tool's binary is present Heramba runs
`<tool> scan <path> --json` and folds its verdict into one report; when it's absent you get an
explicit gap ("not installed — here's what it would catch"), never a silent pass. Install the
tools you want, skip the ones you don't — the centrepiece adapts.

```bash
heramba shield --target ./suspect-dir              # run every available scanner over a path
heramba shield --target ./model.pt --json          # machine-readable, one aggregated verdict
heramba shield --target ./build --fail-on findings  # CI gate: exit non-zero on a hit
#   --fail-on none|findings|error|gap  (gap = fail if a defensive tool isn't installed)
```

## Decoys & canaries

No legitimate client ever reaches the decoy surface — that's why the signal is
clean. Nothing to tune, no false-positive rate. Alongside exact-path lures,
Heramba defines **decoy zones** — prefixes like `/.git/`, `/.aws/`, `/actuator/`
under which *every* path is a lure, so a scanner walking a family (`/.git/HEAD`,
`/.git/refs/…`) trips the trap on the first request, not just on a single known
file.

<img src="docs/assets/lifecycle.svg" alt="Decoy and canary lifecycle" width="100%">

**Stack presets** tailor the lures to your framework — a Rails attacker probes
`/config/master.key`, a Laravel one probes `/storage/logs/laravel.log` — so the
decoys look native and catch an agent enumerating "believable" paths:

```bash
heramba decoys presets              # node | next | rails | django | laravel | wordpress | spring
heramba decoys list --preset rails  # preview the lures a preset adds
heramba serve --preset rails        # (or decoys.preset / HERAMBA_PRESET)

heramba decoys list                 # the active lure surface
heramba decoys canary db-password   # mint a plantable canary token
```

More: [decoys & canaries](docs/decoys.md).

## Counter-agent deception

Autonomous assessment agents read and reason over responses, then chase the best
leads. In protect mode Heramba injects **fabricated** vulnerability leads for
sources the classifier flags — invisible to humans — then **catches the agent
that chases them**: the fake paths are registered as decoys and the lure key is
watched as a canary.

<img src="docs/assets/counter-loop.svg" alt="Counter-agent closed loop" width="100%">

Inspired by static injectors like
[SpikeStrip](https://github.com/Arcanum-Sec/SpikeStrip), applied at runtime and
closed-loop. More: [counter-agent deception](docs/counter-agent.md).

## Deploy

<img src="docs/assets/deployments.svg" alt="Deployment shapes: reverse proxy, sidecar, honeypot-only" width="100%">

Reverse proxy in front of your app, sidecar in the same pod, or honeypot-only
(no upstream). Same binary, same config. Full guide: [deployment](docs/deployment.md).

## Detections

<img src="docs/assets/events.svg" alt="Event kinds and severity legend" width="100%">

Detections stream to an alert sink as text or JSONL, with a per-session
shutdown summary. Details: [metrics & alerting](docs/metrics.md).

### Live dashboard — `heramba watch`

A real-time "you're being attacked right now" view (shown at the top of this
README). It consumes the same JSONL event stream the edge emits, so it attaches
to any deployment with no coupling — tail a live sink, read a pipe, or replay a
recorded attack:

```bash
# point the alert sink at a JSONL file in .heramba.yml:
#   alert: { format: jsonl, file: events.jsonl }
heramba serve &
heramba watch                                   # follows alert.file from config
heramba watch events.jsonl                      # or name the sink explicitly
heramba watch --replay --speed 1 demo/attack.jsonl   # replay a recorded attack (demo)
```

The dashboard clusters sources into campaigns, flags a **swarm** the moment one
campaign fans out across multiple identities, and maps every decoy/canary the
attacker walks into. Keys: `q` quit · `space` pause · `c` clear.

## What's shipped vs planned

**Data plane — shipped (real, tested, live in `serve`):**
- ✅ Reverse-proxy edge runtime with observe/protect modes
- ✅ Decoy endpoints + registry, zero-FP `decoy_hit` detection
- ✅ Cryptographic canary tokens + edge detection (path/query/headers/body)
- ✅ **Counter-agent prompt decoys** — inject fabricated leads for flagged AI agents; the fake paths become decoys + the key a canary (protect mode)
- ✅ Deterministic, **configurable** agentic-traffic classifier (explainable signals)
- ✅ Signal denial: response-header normalization + timing jitter
- ✅ Deny-by-default egress/callback firewall + per-source rate limiting (protect mode)
- ✅ Alert sinks (text / JSONL / webhook) + detection counting/summary; CLI (`serve`/`watch`/`decoys`/`config`/`doctor`/`experiment`)
- ✅ **SIEM sinks** — Splunk HEC · Datadog Logs · Elasticsearch · CEF/syslog (config + `HERAMBA_SPLUNK_URL`/`DATADOG_API_KEY`/`ELASTIC_URL`/`SYSLOG_ADDRESS`)
- ✅ **Live attack dashboard** `heramba watch` — real-time TUI over the event stream (sources, campaigns/swarm, decoy map); follows a live sink or replays a capture

**Intelligence plane — shipped, tested; evidence→campaign→swarm live-wired into `serve`:**
- ✅ Normalized evidence model (`Observation`/`Fact`/`Hypothesis`) with provenance, validation, append-only persistence
- ✅ Temporal **campaign reconstruction**: sessions (observed) vs actors/campaigns (inferred), never equating an IP with an identity; merge/split correction; explainable timelines
- ✅ **Swarm-coordination detection** (sequential / independent / coordinated / legit-automation) — synchrony + shared/divided targeting + enumeration, *not* UA or rate alone
- ✅ Business-logic detection (BOLA/IDOR + workflow-sequence abuse) via OpenAPI ingest
- ✅ Multi-sensor correlation (app / auth / network) with dedup, health, backpressure
- ✅ Bounded **active learning** (competing hypotheses, info-gain, budget)

**Adaptive-defense & research planes — shipped as tested libraries + labs + `heramba experiment`:**
- ✅ Deterministic policy + bounded **adaptive containment** (shadow default, approval/expiry/rollback, emergency disable, injection-proof)
- ✅ Stateful **deception app** (seeded coherent synthetic world, production-isolated)
- ✅ Defender-controlled real/synthetic **attack graphs** (real graph fails closed on export)
- ✅ Reproducible **four-baseline evaluation** harness with measured metrics + uncertainty
- ✅ Six locally-gradable **conference labs** (`labs/`)

See the full [capability matrix](docs/engineering/EXECUTION_STATUS.md) and
[implementation plan](docs/architecture/implementation-plan.md).

**Research & assurance (Phase 2 — shipped, tested):** a pre-registered,
leakage-checked protocol and reproducible experiments quantify the claims above
(H1–H5), with honest targets-vs-observed accounting. See the
[research report](docs/research/research-report.md),
[capability matrix](docs/research/capability-matrix.md), and
[assurance report](docs/security/assurance-report.md). Run them:

```bash
heramba research coord       # H1: coordination detection (4 methods + ablations)
heramba research objective   # H2: deception vs attacker objective (5 arms)
heramba research coevolve    # H3: adaptation race & ablations
heramba research stats       # targets-vs-observed scorecard
```

**Planned / next integration steps (tracked honestly):**
- ✅ Run the strategy engine inline from `serve` (shadow mode) and auto-mount the deception app (`serve --deception`)
- ✅ Coordination FPR driven to **0.7%** (meets the 1% target at the point estimate); H4 missing-sensor sweep now quantified (`heramba research h4`)
- ✅ Added a UA/header-consistency classifier signal (spoofed-browser tell)
- ◻ True wire-level fingerprinting (JA3/JA4 TLS, raw header ordering — needs capture below net/http)
- ◻ Content-level deception; **online** deception-policy optimization (offline evaluator shipped)
- ◻ More alert sinks (Slack/SIEM; webhook sink shipped); signed releases / SLSA provenance

See the [CHANGELOG](CHANGELOG.md). Deep dives:
[architecture](docs/architecture.md) · [four planes](docs/architecture/planes.md) ·
[evidence model](docs/evidence.md) · [campaign intelligence](docs/campaign.md) ·
[strategy & containment](docs/strategy.md) · [decoys & canaries](docs/decoys.md) ·
[classifier](docs/classifier.md) · [signal denial](docs/signal-denial.md) ·
[counter-agent](docs/counter-agent.md) · [ARTEX defense](docs/artex-defense.md) · [metrics](docs/metrics.md) ·
[deployment](docs/deployment.md) · [threat model](docs/threat-model.md) ·
[research protocol](docs/research/protocol.md) · [reproducibility](docs/research/reproducibility.md) ·
[labs](labs/)

## Free community engine vs commercial

The engine is genuinely useful standalone and stays that way. The commercial
tier adds what's valuable at scale and can't be copied off a laptop —
AI-augmented classification, believable decoy *content*, managed cross-customer
threat intelligence, and hosted operations. The free engine never has a basic
withheld; it just doesn't ship the premium layers. (Boundary and rationale:
[docs/](docs/).)

## Safety & responsible use

Heramba is **defensive**. Observe mode is the default and never alters or blocks
legitimate traffic. Protect mode's inline actions are bounded and documented. No
LLM sits on the detection path, so nothing an attacker sends can prompt-inject
the decision. The counter-agent lures are false *bait*, never a payload aimed at
the agent's host. Report vulnerabilities via [SECURITY.md](SECURITY.md).

## Contributing & license

Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) (CLA required).
Licensed under **FSL-1.1-ALv2** (converts to Apache-2.0 two years after each
release); see [LICENSE](LICENSE) and [NOTICE](NOTICE).

<div align="center"><sub>Heramba is part of the Armur security suite.</sub></div>
