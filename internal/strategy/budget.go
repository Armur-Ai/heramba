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
// The budget keeps a running total per subject and globally, and prunes expired
// spends by dropping the time-ordered prefix, so Reserve is amortised O(1) (each
// spend is pruned exactly once) regardless of the cap size. This assumes the
// clock is monotonic non-decreasing, which it is for real time and for every
// test clock here; spends are therefore appended in non-decreasing time order
// and the expired ones always form a prefix.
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
	subjTotal  map[string]int // running sum of unexpired weights per subject
	global     []spend
	globalTot  int // running sum of unexpired global weights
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
		subjTotal:  map[string]int{},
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

// pruneSubject drops the expired (time-ordered) prefix of one subject's spends
// and keeps its running total in sync. Caller holds the lock.
func (b *BlastBudget) pruneSubject(key string, now time.Time) {
	spends := b.perSubject[key]
	if len(spends) == 0 {
		return
	}
	cutoff := now.Add(-b.window)
	i, removed := 0, 0
	for i < len(spends) && !spends[i].at.After(cutoff) {
		removed += spends[i].weight
		i++
	}
	if i == 0 {
		return
	}
	b.subjTotal[key] -= removed
	if i == len(spends) {
		delete(b.perSubject, key)
		delete(b.subjTotal, key)
		return
	}
	b.perSubject[key] = spends[i:]
}

// pruneGlobal drops the expired prefix of the global spend log and keeps the
// running global total in sync. Caller holds the lock.
func (b *BlastBudget) pruneGlobal(now time.Time) {
	if len(b.global) == 0 {
		return
	}
	cutoff := now.Add(-b.window)
	i, removed := 0, 0
	for i < len(b.global) && !b.global[i].at.After(cutoff) {
		removed += b.global[i].weight
		i++
	}
	if i == 0 {
		return
	}
	b.globalTot -= removed
	b.global = b.global[i:]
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
	b.pruneSubject(key, now)
	b.pruneGlobal(now)

	usedSubj := b.subjTotal[key]
	if b.maxPerSubj > 0 && usedSubj+weight > b.maxPerSubj {
		return false, usedSubj
	}
	if b.maxGlobal > 0 && b.globalTot+weight > b.maxGlobal {
		return false, usedSubj
	}
	b.perSubject[key] = append(b.perSubject[key], spend{at: now, weight: weight})
	b.subjTotal[key] += weight
	b.global = append(b.global, spend{at: now, weight: weight})
	b.globalTot += weight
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
	key := subjectKey(scope)
	b.pruneSubject(key, b.now())
	return b.subjTotal[key]
}
