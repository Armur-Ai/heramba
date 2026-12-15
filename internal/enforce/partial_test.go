package enforce

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

// stepAdapter is a two-step provider adapter whose second step can be made to
// fail, so it half-applies. It embeds refAdapter for the discovery/validation
// surface and overrides only the effect seam.
type stepAdapter struct {
	*refAdapter
	mu          sync.Mutex
	failStep2   bool
	failAll     bool
	appliedNode string // records the applied sub-step after reversal checks
	reversed    bool
}

func newStepAdapter() *stepAdapter { return &stepAdapter{refAdapter: newRefAdapter()} }

func (s *stepAdapter) Enforce(a strategy.Action) (string, error) {
	if err := s.ValidateAction(a); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failAll {
		return "", errors.New("provider rejected before any sub-step applied")
	}
	// Step 1 applies.
	s.appliedNode = "node-a"
	if s.failStep2 {
		// Step 2 failed AFTER step 1 took effect: half-applied.
		return "", &PartialError{
			Applied: []string{"node-a"},
			Pending: []string{"node-b"},
			Token:   "tok-node-a",
			Cause:   errors.New("node-b unreachable"),
		}
	}
	return "tok-both", nil
}

func (s *stepAdapter) Rollback(_ strategy.Action, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token != "tok-node-a" && token != "tok-both" {
		return ErrUnknownToken
	}
	s.reversed = true
	s.appliedNode = ""
	return nil
}

func mintRateLimit(t *testing.T) (strategy.AuthorizedAction, strategy.Action) {
	t.Helper()
	act := strategy.NewAction(strategy.ActionRateLimit, strategy.Scope{SourceKey: "1.2.3.4"},
		strategy.ImpactLow, time.Minute, "test").
		WithEvidence(evidence.EvidenceRef{ID: evidence.NewID("se"), Note: "t"})
	k := strategy.NewKernel(strategy.DefaultPolicy(), strategy.ModeEnforce, nil)
	res := k.Authorize(strategy.Recommend(act))
	if res.Authorized == nil {
		t.Fatalf("expected the kernel to mint an authorised action, got verdict %q", res.Decision.Verdict)
	}
	return *res.Authorized, act
}

func TestPartialExecutionIsRecordedAndNotContained(t *testing.T) {
	aa, _ := mintRateLimit(t)
	a := newStepAdapter()
	a.failStep2 = true

	r := Apply(a, aa)
	if r.State != StatePartial {
		t.Fatalf("want StatePartial, got %q", r.State)
	}
	if r.Contained() {
		t.Fatal("a partial application must NOT report Contained()=true")
	}
	if r.RollbackToken != "tok-node-a" {
		t.Fatalf("partial receipt must carry the rollback token for the applied sub-step, got %q", r.RollbackToken)
	}
	if len(r.Applied) != 1 || r.Applied[0] != "node-a" || len(r.Pending) != 1 || r.Pending[0] != "node-b" {
		t.Fatalf("partial receipt must name applied/pending sub-steps, got applied=%v pending=%v", r.Applied, r.Pending)
	}
	// The applied sub-step must be reversible from the receipt.
	if !r.NeedsReversal() {
		t.Fatal("partial receipt should need reversal")
	}
	if err := Reverse(a, aa, r); err != nil {
		t.Fatalf("reversing a partial receipt should succeed: %v", err)
	}
	if !a.reversed || a.appliedNode != "" {
		t.Fatal("reversal should have undone the applied sub-step")
	}
}

func TestFullFailureIsNotContained(t *testing.T) {
	aa, _ := mintRateLimit(t)
	a := newStepAdapter()
	a.failAll = true

	r := Apply(a, aa)
	if r.State != StateFailed {
		t.Fatalf("want StateFailed, got %q", r.State)
	}
	if r.Contained() || r.NeedsReversal() {
		t.Fatal("a full failure is neither contained nor needs reversal")
	}
	if r.RollbackToken != "" {
		t.Fatalf("a full failure leaves no rollback token, got %q", r.RollbackToken)
	}
}

func TestFullApplicationIsContained(t *testing.T) {
	aa, _ := mintRateLimit(t)
	a := newStepAdapter()

	r := Apply(a, aa)
	if r.State != StateApplied || !r.Contained() {
		t.Fatalf("a clean application should be StateApplied + Contained, got %q", r.State)
	}
	if r.RollbackToken != "tok-both" {
		t.Fatalf("applied receipt must carry a rollback token, got %q", r.RollbackToken)
	}
	if err := Reverse(a, aa, r); err != nil {
		t.Fatalf("reversing a full application should succeed: %v", err)
	}
}

// The strategy.Engine itself must not assume success on a provider failure: a
// partial/failed Enforce leaves the action Rejected (never Enforced), so the
// engine never records a false "contained" either.
func TestEngineDoesNotAssumeSuccessOnPartial(t *testing.T) {
	a := newStepAdapter()
	a.failStep2 = true
	eng := strategy.NewEngine(strategy.DefaultPolicy(), strategy.ModeEnforce, a)
	act := strategy.NewAction(strategy.ActionRateLimit, strategy.Scope{SourceKey: "9.9.9.9"},
		strategy.ImpactLow, time.Minute, "test").
		WithEvidence(evidence.EvidenceRef{ID: evidence.NewID("se"), Note: "t"})
	ex := eng.Submit(act)
	if ex.Status == strategy.StatusEnforced {
		t.Fatal("engine must not mark a half-applied action as Enforced (no false containment)")
	}
	if ex.Status != strategy.StatusRejected {
		t.Fatalf("a provider failure should leave the action Rejected, got %q", ex.Status)
	}
}

// Apply refuses an unminted (zero-value) AuthorizedAction: the chokepoint holds
// in the partial-execution path too.
func TestApplyRefusesUnmintedAction(t *testing.T) {
	a := newStepAdapter()
	r := Apply(a, strategy.AuthorizedAction{})
	if r.State != StateFailed {
		t.Fatalf("an unminted action must fail-closed, got %q", r.State)
	}
	if !strings.Contains(r.Err, "not authorised") {
		t.Fatalf("expected a not-authorised failure, got %q", r.Err)
	}
}
