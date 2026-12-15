# The guardrail kernel

The guardrail kernel (`internal/strategy`, stream KERN) is the single
deterministic chokepoint that **every** proposed defensive action must cross
before any enforcement. It is the formal trust boundary between a
*recommendation* — which anything can produce, including the heuristic planner
or an AI assistant — and an *authorised action*, which only the kernel can mint.
This document describes what it guarantees, how it is enforced in the type
system, and — honestly — what it does **not** do.

## Why a kernel

Heramba's invariants (`IMPLEMENTATION.md` §1) require that **no enforcement
action is ever taken on model output alone** and that **untrusted content can
never steer trusted policy**. The policy layer (`Policy.Evaluate`) already
decides deterministically on typed fields. The kernel formalises that layer into
a named boundary with three additional properties:

1. **Only the kernel mints authority.** A `Recommendation` is inert: it wraps a
   proposed `Action` but exposes no method that causes an effect. The only token
   the enforcement path accepts is an `AuthorizedAction`, and that type cannot be
   constructed outside `package strategy` — all its fields are unexported, there
   is no exported constructor, and an unexported `minted` marker is set solely by
   the kernel. A zero-value `AuthorizedAction` (the only kind external code can
   build) reports `IsAuthorized() == false` and is refused by `Enforce` with
   `ErrNotAuthorized` before the executor is ever touched. This is the
   single-chokepoint guarantee at the type level (H1-KERN-04 / H1-ACT-06).

2. **Four machine-checkable decisions.** `Kernel.Authorize` returns a
   `KernelDecision` whose verdict is one of:

   | Verdict         | Meaning                                                              | Mints action? |
   |-----------------|----------------------------------------------------------------------|---------------|
   | `allow`         | policy permits, posture is enforce, and the blast-radius budget fits | yes           |
   | `deny`          | policy forbids, or the blast-radius budget is exhausted              | no            |
   | `need_approval` | policy permits but the impact requires a human                       | no            |
   | `dry_run_only`  | policy permits but posture is observe/shadow — validated, never run  | no            |

   Every decision carries **enumerated `ReasonCode`s** (not free text) and a
   bound **`policy_version`**, so audit, metrics, and tests branch on codes, not
   on string-matching. There is no un-reasoned decision — a property enforced by
   property tests and a fuzz target.

3. **Blast-radius budgets.** Individually-permissible actions can still do
   collective harm. `BlastBudget` caps the aggregate impact *weight* the kernel
   will authorise per scope subject (and optionally globally) within a sliding
   window. Only enforced actions consume it; dry-run-only never does.
   Reservation is atomic, so under concurrent proposals exactly the cap is
   granted — never more (H1-ACT-05).

## Inputs are typed only

The kernel reads only a `Recommendation`'s typed `Action` fields — type, scope,
impact, duration, and evidence *references*. It never reads the expected-benefit
string, evidence *notes*, the proposer identity, model output, or any
attacker-controlled bytes. A type-level test and a fuzz target confirm that
injecting hostile free text into those slots yields an **identical** verdict and
reason set. Prompt injection is therefore structurally impossible at this
boundary: there is no field an attacker can populate that the kernel trusts.

## Posture and the OBSERVE-safe default

The kernel runs under a `Mode`:

- **`ModeShadow`** (the default): every policy-permitted action is
  `dry_run_only`. Nothing is minted, nothing is enforced, nothing consumes
  budget. This is the OBSERVE-safe default (invariant 6).
- **`ModeEnforce`**: policy-permitted actions are authorised (subject to the
  budget) and minted.

The `Engine` wires the kernel into the production path: `Submit` and `Approve`
route every action through `Kernel.decide` under the engine's *effective*
posture, which is enforce only when the mode is enforce, the emergency
kill-switch is off, and an executor is wired. There is no engine path to a real
effect that does not cross the kernel.

Operator approval (`AuthorizeApproved`) can lift a `need_approval` but can
**never** override a hard `deny`, and the posture and budget gates still apply.

## What this does NOT do (limitations)

Honest claims only (invariant 10):

- **The kernel does not decide *whether* an action is a good idea.** It enforces
  structural safety — bounded scope, cited evidence, bounded duration, impact
  gating, aggregate caps — on a proposal some other component judged
  appropriate. A well-formed but misguided proposal still passes.
- **Impact and budget weights are heuristics, not calibrated measurements.** The
  weights (`none=0, low=1, medium=4, high=16`) encode a deliberate ordering, not
  a measured blast radius. They bound aggregate authority; they do not claim to
  predict real-world harm.
- **Signed-policy loading is not yet implemented** (H1-KERN-05). The kernel today
  trusts the in-process `Policy` it is constructed with. Tamper-evident,
  signed, versioned policy loading is a separate, still-open task.
- **The budget is in-memory and per-process.** It is not yet shared across a
  multi-node deployment; aggregate caps hold within one engine instance only.
- **A kernel-minted authorisation is not proof the effect succeeded.** It
  authorises an attempt; verification of the real effect is the enforcement
  adapter's and the verification subsystem's job (streams ENF/VER), not the
  kernel's.

## Measured cost

Microbenchmarks (`kernel_bench_test.go`, Apple M5 Pro, `go test -bench`):

| Operation                         | ns/op | allocs/op |
|-----------------------------------|-------|-----------|
| `Kernel.Authorize` (allow)        | ~307  | 7         |
| `Kernel.Authorize` (deny)         | ~70   | 4         |
| `Kernel.Authorize` (allow+budget) | ~361  | 8         |
| `BlastBudget.Reserve`             | ~93   | 1         |

These bound the chokepoint's cost for later regression tracking (the budget's
reservation is amortised O(1) regardless of cap size). They are a point
measurement on one machine, not a throughput or latency claim.

## Where it lives

| Concern                         | File                         |
|---------------------------------|------------------------------|
| Decision contract (verdicts, reason codes, policy_version) | `reasons.go` |
| Policy evaluation + codes       | `policy.go`                  |
| Inert recommendation            | `recommendation.go`          |
| Unforgeable authorised action   | `authorized.go`              |
| Blast-radius budget             | `budget.go`                  |
| Kernel chokepoint               | `kernel.go`                  |
| Guarded enforcement entrypoint  | `enforce.go`                 |
| Engine integration              | `engine.go`                  |

Tests: `kernel_test.go`, `kernel_budget_test.go`, `kernel_property_test.go`,
`kernel_fuzz_test.go`, `chokepoint_test.go`, `budget_*_test.go`,
`engine_kernel_test.go`, `planner_kernel_test.go`.
