package strategy

import (
	"sync"
	"time"
)

// Blast-radius budget (H1-ACT-05). Individually-permissible actions can still do
// collective harm: ten "low-impact" rate limits on ten sessions of one real
// customer is a denial of service in aggregate. A blast-radius budget caps the
// total impact the kernel will authorise per scope subject within a sliding time
// window, so a sequence of actions that each pass policy cannot collectively
// exceed a configured limit. The budget is consulted by the kernel ONLY for
// actions it would otherwise authorise, and only enforced (not dry-run) actions
// consume it.

// impactWeight maps an Impact to an integer cost. These weights are the budget's
// unit of account: higher-impact actions spend more of a window's allowance.
// Weights are deliberately super-additive (high > 2*medium) so that one
// high-impact action dominates a window the way it dominates real blast radius.
var impactWeight = map[Impact]int{
	ImpactNone:   0,
	ImpactLow:    1,
	ImpactMedium: 4,
	ImpactHigh:   16,
}

// ImpactWeight returns the budget cost of an impact level. An unknown impact is
// treated as the most expensive known level (fail-closed: an unrecognised
// impact must never be cheap).
func ImpactWeight(i Impact) int {
	if w, ok := impactWeight[i]; ok {
		return w
	}
	return impactWeight[ImpactHigh]
}

// spend is one recorded authorisation's cost at a point in time.
type spend struct {
	at     time.Time
	weight int
}

// BlastBudget caps the aggregate impact weight the kernel will authorise, both
// per scope subject and (optionally) globally, within a sliding time window.
// It is safe for concurrent use: the kernel may face concurrent proposals, and
// reservation is an atomic check-and-record so two concurrent actions can never
// both consume the last of a budget.
//
// A nil *BlastBudget means "no budget configured" — every method is nil-safe and
// treats a nil budget as unlimited, so the kernel can hold an optional budget
// without nil checks at the call site.
type BlastBudget struct {
	mu         sync.Mutex
	window     time.Duration
	maxPerSubj int // max aggregate weight per scope subject per window
	maxGlobal  int // max aggregate weight across all subjects per window; 0 = unlimited
	now        Clock
	perSubject map[string][]spend
	global     []spend
}

// NewBlastBudget builds a budget capping each scope subject to maxPerSubject
// aggregate impact weight within the given sliding window. The global cap is
// unlimited until WithGlobalCap is set. A maxPerSubject <= 0 means per-subject
// is unlimited (only the global cap, if any, applies).
func NewBlastBudget(window time.Duration, maxPerSubject int) *BlastBudget {
	return &BlastBudget{
		window:     window,
		maxPerSubj: maxPerSubject,
		now:        func() time.Time { return time.Now().UTC() },
		perSubject: map[string][]spend{},
	}
}

// WithGlobalCap sets an aggregate cap across all subjects per window and returns
// the budget for chaining. A max <= 0 leaves the global cap unlimited.
func (b *BlastBudget) WithGlobalCap(max int) *BlastBudget {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	b.maxGlobal = max
	b.mu.Unlock()
	return b
}

// WithClock overrides the clock (tests).
func (b *BlastBudget) WithClock(c Clock) *BlastBudget {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	b.now = c
	b.mu.Unlock()
	return b
}

// subjectKey derives the budget bucket for a scope. It reuses Scope.Subject so a
// budget keys on the same bounded subject policy already requires.
func subjectKey(s Scope) string {
	kind, id := s.Subject()
	if kind == "" || id == "" {
		return ""
	}
	return kind + ":" + id
}

// prune drops spends older than the window. Caller holds the lock.
func (b *BlastBudget) prune(now time.Time) {
	cutoff := now.Add(-b.window)
	for k, spends := range b.perSubject {
		kept := spends[:0]
		for _, sp := range spends {
			if sp.at.After(cutoff) {
				kept = append(kept, sp)
			}
		}
		if len(kept) == 0 {
			delete(b.perSubject, k)
		} else {
			b.perSubject[k] = kept
		}
	}
	gkept := b.global[:0]
	for _, sp := range b.global {
		if sp.at.After(cutoff) {
			gkept = append(gkept, sp)
		}
	}
	b.global = gkept
}

func sumWeights(spends []spend) int {
	total := 0
	for _, sp := range spends {
		total += sp.weight
	}
	return total
}

// Reserve atomically checks a proposed action's impact weight against both the
// per-subject and global caps and, if it fits, records the spend. It returns
// whether the reservation succeeded and the per-subject weight already used in
// the current window (before this reservation). A zero-weight action (impact
// none) always succeeds and records nothing — it has no blast radius.
//
// Reservation is all-or-nothing: if either cap would be breached, nothing is
// recorded and ok is false.
func (b *BlastBudget) Reserve(scope Scope, impact Impact) (ok bool, usedBefore int) {
	if b == nil {
		return true, 0
	}
	weight := ImpactWeight(impact)
	if weight == 0 {
		return true, 0
	}
	key := subjectKey(scope)
	if key == "" {
		// An unbounded scope has no bucket; fail closed. In practice policy
		// denies an unbounded scope before the kernel ever reserves.
		return false, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.prune(now)

	usedSubj := sumWeights(b.perSubject[key])
	if b.maxPerSubj > 0 && usedSubj+weight > b.maxPerSubj {
		return false, usedSubj
	}
	if b.maxGlobal > 0 && sumWeights(b.global)+weight > b.maxGlobal {
		return false, usedSubj
	}
	b.perSubject[key] = append(b.perSubject[key], spend{at: now, weight: weight})
	b.global = append(b.global, spend{at: now, weight: weight})
	return true, usedSubj
}

// Used reports the aggregate impact weight currently charged to a scope subject
// within the window (after pruning). A nil budget reports 0.
func (b *BlastBudget) Used(scope Scope) int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.prune(b.now())
	return sumWeights(b.perSubject[subjectKey(scope)])
}
