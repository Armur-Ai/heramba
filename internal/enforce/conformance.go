package enforce

import (
	"context"
	"fmt"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

// ContractViolations runs the adapter-independent invariants every Adapter must
// satisfy and returns a list of human-readable violations (empty slice means
// conformant). It is a reusable building block each concrete adapter's tests
// call, so the contract is enforced once and uniformly rather than re-asserted
// ad hoc per adapter.
//
// It performs ONLY read-only / side-effect-free calls — discovery, validation,
// dry-run, health, and status/verify on an id the adapter has never seen. It
// never calls Enforce or Rollback, so it is safe to run against a live adapter.
func ContractViolations(ctx context.Context, a Adapter) []string {
	var v []string
	caps := a.Capabilities()
	if caps.Name == "" {
		v = append(v, "Capabilities().Name is empty (every adapter must self-identify)")
	}
	if len(caps.ActionTypes) == 0 {
		v = append(v, "Capabilities().ActionTypes is empty (an enforcement adapter must handle at least one action type)")
	}
	if h := a.Health(ctx); h.Name != caps.Name {
		v = append(v, fmt.Sprintf("Health().Name %q != Capabilities().Name %q (health must identify the same adapter)", h.Name, caps.Name))
	}
	// Status/Verify on an id the adapter has never enforced must report
	// not-known / not-verified rather than inventing a record (fail-honest).
	if st, err := a.Status(ctx, evidence.NewID("contract-unknown")); err == nil && st.Known {
		v = append(v, "Status(unknown id) reports Known=true (an adapter must not invent records)")
	}
	if ver, err := a.Verify(ctx, evidence.NewID("contract-unknown")); err == nil && ver.Verified {
		v = append(v, "Verify(unknown id) reports Verified=true (absence of a record is never verification)")
	}
	// Discovery must be honest about dry-run: if it claims support, a dry-run of
	// a handled action must be Available.
	if caps.SupportsDryRun && len(caps.ActionTypes) > 0 {
		probe := strategy.NewAction(caps.ActionTypes[0], strategy.Scope{SourceKey: "contract-probe"},
			strategy.ImpactLow, time.Minute, "enforce-contract")
		if dr, err := a.DryRun(ctx, probe); err == nil && !dr.Available {
			v = append(v, "Capabilities().SupportsDryRun is true but DryRun reports Available=false for a handled action")
		}
	}
	// Every declared action type must pass ValidateAction for a well-formed
	// action of that type (the adapter claims to handle it, so it must accept it).
	for _, at := range caps.ActionTypes {
		probe := strategy.NewAction(at, strategy.Scope{SourceKey: "contract-probe"},
			strategy.ImpactLow, time.Minute, "enforce-contract")
		if err := a.ValidateAction(probe); err != nil {
			v = append(v, fmt.Sprintf("ValidateAction rejects a well-formed %q action it claims to handle: %v", at, err))
		}
	}
	return v
}
