package invariant

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
)

// TestEndToEndLibrarySweep wires the whole subsystem the way a deployment would:
// the full built-in library in a registry, a customer exception, an evidence
// emitter, and a periodic full-sweep over a mixed environment. It proves the
// H4-INV-02/03 acceptance criteria compose: real violations alarm as evidence,
// an exception-covered violation does not alarm, and holding subjects are silent.
func TestEndToEndLibrarySweep(t *testing.T) {
	reg := NewRegistry()
	reg.MustRegister(
		ServiceAccountNotAdmin(),
		StorageNotPublic(),
		WorkloadApprovedImage("registry/app:1.0"),
		ServiceInApprovedNetwork("vpc/private"),
		AgentToolsWithinApprovedSet("search", "read_file"),
		ConfigHasValidProvenance("ci-signer"),
		ResourceInAuthorizedTenant("tenant-a"),
	)
	if reg.Len() != 7 {
		t.Fatalf("expected 7 library invariants, got %d", reg.Len())
	}

	// Customer exception: the break-glass service account "ci-root" is allowed
	// to be admin during a documented window.
	set, err := NewExceptionSet(Exception{
		ID: "bg-1", InvariantID: "lib.service_account_not_admin",
		SubjectKind: KindServiceAccount, SubjectID: "ci-root",
		Reason: "documented break-glass window", Approver: "secops",
	})
	if err != nil {
		t.Fatalf("exception set: %v", err)
	}

	store := evidence.NewStore()
	ev, err := NewEvaluator(Config{
		Registry:   reg,
		Exceptions: set,
		Emitter:    NewEmitter(store),
		Clock:      &fakeClock{t: time.Date(2026, 12, 15, 22, 0, 0, 0, time.UTC)},
	})
	if err != nil {
		t.Fatalf("new evaluator: %v", err)
	}

	env := []Subject{
		// clean subjects — silent
		{Kind: KindServiceAccount, ID: "ci-ok", Attrs: map[string]Attr{AttrRoles: {"deployer"}}},
		{Kind: KindAgent, ID: "assistant", Attrs: map[string]Attr{AttrTools: {"search"}}},
		// a real agent capability-drift violation — must alarm
		{Kind: KindAgent, ID: "rogue", Attrs: map[string]Attr{AttrTools: {"search", "shell_exec"}}},
		// a real storage exposure — must alarm
		{Kind: KindStorage, ID: "exports", Attrs: map[string]Attr{AttrVisibility: {"public-read"}}},
		// an admin service account that IS covered by an exception — must NOT alarm
		{Kind: KindServiceAccount, ID: "ci-root", Attrs: map[string]Attr{AttrRoles: {"admin"}}},
	}

	vs, err := ev.CheckAll(env)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}

	var alarmed, suppressed int
	for _, v := range vs {
		if v.Suppressed() {
			suppressed++
		} else {
			alarmed++
		}
	}
	if alarmed != 2 {
		t.Errorf("expected 2 alarming violations (rogue agent, public storage), got %d (%+v)", alarmed, vs)
	}
	if suppressed != 1 {
		t.Errorf("expected 1 suppressed violation (break-glass account), got %d", suppressed)
	}

	// Evidence: exactly the two alarming violations, each an Observation + Fact,
	// and never a hypothesis. The suppressed one raised nothing.
	events, facts, hyps, _ := store.Counts()
	if events != 2 || facts != 2 {
		t.Fatalf("expected 2 events + 2 facts, got events=%d facts=%d", events, facts)
	}
	if hyps != 0 {
		t.Fatalf("invariant violations must never emit a hypothesis, got %d", hyps)
	}
}
