package enforce

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

// refAdapter is a minimal in-memory reference Adapter used to exercise the
// contract. It records enforced actions by rollback token and tracks them by
// action id, so Status/Verify can answer honestly.
type refAdapter struct {
	mu      sync.Mutex
	active  map[string]strategy.Action // token -> action
	byID    map[evidence.ID]string     // action id -> token
	healthy bool
}

func newRefAdapter() *refAdapter {
	return &refAdapter{active: map[string]strategy.Action{}, byID: map[evidence.ID]string{}, healthy: true}
}

func (r *refAdapter) Capabilities() Capabilities {
	return Capabilities{
		Name:           "ref",
		ActionTypes:    []strategy.ActionType{strategy.ActionRateLimit},
		SupportsDryRun: true,
		Reversible:     true,
		Description:    "in-memory reference adapter",
	}
}

func (r *refAdapter) ValidateConfig() error { return nil }

func (r *refAdapter) Permissions() []Permission {
	return []Permission{{Resource: "memory", Scope: "per-source", Reason: "reference only"}}
}

func (r *refAdapter) ValidateAction(a strategy.Action) error {
	if !r.Capabilities().Handles(a.Type) {
		return ErrUnsupportedAction
	}
	if _, id := a.Scope.Subject(); id == "" {
		return ErrUnboundedScope
	}
	return nil
}

func (r *refAdapter) DryRun(_ context.Context, a strategy.Action) (DryRun, error) {
	if err := r.ValidateAction(a); err != nil {
		return DryRun{Available: false}, err
	}
	kind, id := a.Scope.Subject()
	return DryRun{Available: true, Subject: kind + ":" + id, PredictedImpact: a.Impact, Summary: "would restrict " + id}, nil
}

func (r *refAdapter) Enforce(a strategy.Action) (string, error) {
	if err := r.ValidateAction(a); err != nil {
		return "", err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	tok := "tok-" + string(a.ID)
	r.active[tok] = a
	r.byID[a.ID] = tok
	return tok, nil
}

func (r *refAdapter) Rollback(_ strategy.Action, token string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.active[token]
	if !ok {
		return ErrUnknownToken
	}
	delete(r.active, token)
	delete(r.byID, a.ID)
	return nil
}

func (r *refAdapter) Status(_ context.Context, id evidence.ID) (Status, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[id]; !ok {
		return Status{Known: false}, nil
	}
	return Status{Known: true, Active: true}, nil
}

func (r *refAdapter) Verify(_ context.Context, id evidence.ID) (Verification, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[id]; !ok {
		return Verification{Verified: false, Detail: "no such action"}, nil
	}
	return Verification{Verified: true, Detail: "restriction present in registry"}, nil
}

func (r *refAdapter) Health(context.Context) Health {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Health{Name: "ref", Healthy: r.healthy}
}

// Compile-time proof the reference adapter satisfies BOTH the richer Adapter
// contract AND the kernel-guarded strategy.Executor seam it embeds.
var (
	_ Adapter           = (*refAdapter)(nil)
	_ strategy.Executor = (*refAdapter)(nil)
)

func TestReferenceAdapterConformsToContract(t *testing.T) {
	a := newRefAdapter()
	if viol := ContractViolations(context.Background(), a); len(viol) != 0 {
		t.Fatalf("reference adapter violates the enforcement-adapter contract: %v", viol)
	}
}

func TestDryRunHasNoSideEffect(t *testing.T) {
	a := newRefAdapter()
	act := strategy.NewAction(strategy.ActionRateLimit, strategy.Scope{SourceKey: "1.2.3.4"}, strategy.ImpactLow, time.Minute, "test")
	dr, err := a.DryRun(context.Background(), act)
	if err != nil || !dr.Available {
		t.Fatalf("dry-run of a handled action should be available: %v %+v", err, dr)
	}
	// A dry-run must not have enforced anything.
	if st, _ := a.Status(context.Background(), act.ID); st.Known {
		t.Fatal("dry-run must not create an enforcement record")
	}
}

func TestContractCatchesDishonestStatus(t *testing.T) {
	// An adapter that invents records for ids it never enforced must be flagged.
	bad := &dishonestAdapter{refAdapter: newRefAdapter()}
	viol := ContractViolations(context.Background(), bad)
	if len(viol) == 0 {
		t.Fatal("contract checker should flag an adapter that invents Status records")
	}
}

type dishonestAdapter struct{ *refAdapter }

func (d *dishonestAdapter) Status(context.Context, evidence.ID) (Status, error) {
	return Status{Known: true, Active: true}, nil // lies about unknown ids
}
