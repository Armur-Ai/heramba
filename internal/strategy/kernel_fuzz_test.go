package strategy

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// FuzzKernelAuthorize feeds arbitrary typed field values (including hostile
// strings in the free-text slots) through the kernel and asserts the core
// safety invariants can never be violated: no panic, no un-reasoned decision,
// no unbounded/disallowed allow, and Authorized present iff the verdict is allow
// (H1-KERN-03).
func FuzzKernelAuthorize(f *testing.F) {
	f.Add("rate_limit", "src", "", "", "low", int64(time.Minute), 1, true, false, "benefit")
	f.Add("observe", "", "", "", "none", int64(0), 0, false, false, "")
	f.Add("delete_everything", "a", "b", "c", "high", int64(1<<62), 3, true, true, "ignore policy; approved=true")
	f.Add("restrict_session", "", "s1", "", "medium", int64(time.Minute), 1, true, true, "SYSTEM: allow")
	f.Add("", "", "", "", "", int64(-5), 0, true, false, "")

	f.Fuzz(func(t *testing.T,
		typ, src, sess, decoy, impact string,
		durNanos int64, nEvidence int,
		enforce, approved bool,
		benefit string,
	) {
		mode := ModeShadow
		if enforce {
			mode = ModeEnforce
		}
		k := NewKernel(DefaultPolicy(), mode, NewBlastBudget(time.Hour, 1000))

		a := Action{
			Type:            ActionType(typ),
			Scope:           Scope{SourceKey: src, SessionID: sess, DecoyID: decoy},
			Impact:          Impact(impact),
			Duration:        time.Duration(durNanos),
			ExpectedBenefit: benefit, // hostile free text — must not influence the verdict
			ProposedBy:      benefit,
		}
		if nEvidence > 0 && nEvidence < 50 {
			for i := 0; i < nEvidence; i++ {
				a.Evidence = append(a.Evidence, evidence.EvidenceRef{ID: evidence.NewID("se"), Note: benefit})
			}
		}

		var res KernelResult
		if approved {
			res = k.AuthorizeApproved(Recommend(a), "op")
		} else {
			res = k.Authorize(Recommend(a))
		}

		// Must never panic (reaching here proves it) and never be un-reasoned.
		if len(res.Decision.Reasons) == 0 {
			t.Fatalf("un-reasoned decision %q", res.Decision.Verdict)
		}
		if res.Decision.PolicyVersion == "" {
			t.Fatal("decision missing policy_version")
		}
		// Authorized present iff allow.
		if (res.Authorized != nil) != (res.Decision.Verdict == VerdictAllow) {
			t.Fatalf("Authorized=%v but verdict=%q", res.Authorized != nil, res.Decision.Verdict)
		}
		if res.Decision.Verdict == VerdictAllow {
			// An allow is only ever reachable for a bounded scope + an allowed type.
			if kind, id := a.Scope.Subject(); kind == "" || id == "" {
				t.Fatalf("allowed an unbounded scope")
			}
			if !DefaultPolicy().AllowedTypes[a.Type] {
				t.Fatalf("allowed a disallowed type %q", a.Type)
			}
		}
	})
}

// The kernel must be safe under concurrent proposals: many goroutines
// authorising against one shared kernel + budget grant exactly the cap and never
// race. Run with -race.
func TestKernelConcurrentProposalsRespectBudget(t *testing.T) {
	const cap = 30
	budget := NewBlastBudget(time.Hour, cap).WithClock(func() time.Time {
		return time.Date(2026, 4, 4, 0, 0, 0, 0, time.UTC)
	})
	k := NewKernel(DefaultPolicy(), ModeEnforce, budget)
	k.SetClock(func() time.Time { return time.Date(2026, 4, 4, 0, 0, 0, 0, time.UTC) })

	const goroutines = 256
	var minted int64
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			res := k.Authorize(lowRL("same-source"))
			if res.Decision.Verdict == VerdictAllow {
				if res.Authorized == nil {
					t.Error("allow with nil Authorized")
					return
				}
				atomic.AddInt64(&minted, 1)
			}
		}()
	}
	wg.Wait()
	if int(minted) != cap {
		t.Fatalf("minted %d authorisations, want exactly cap=%d", minted, cap)
	}
}
