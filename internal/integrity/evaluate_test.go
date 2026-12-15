package integrity

import (
	"errors"
	"testing"
	"time"
)

// TestEvaluateAuthorizedDeployRebaselines proves the first acceptance criterion:
// an authorised deploy re-baselines without raising drift.
func TestEvaluateAuthorizedDeployRebaselines(t *testing.T) {
	baseline := mustManifest(t, 1,
		sampleState(CategoryDeploymentManifest, "payments", "v1"),
		sampleState(CategoryAppConfig, "flags", "x"),
	)
	// A deploy changes the payments manifest.
	current := mustManifest(t, 1,
		sampleState(CategoryDeploymentManifest, "payments", "v2"),
		sampleState(CategoryAppConfig, "flags", "x"),
	)
	auth := NewStaticAuthorizer(AuthorizedChange{
		ID:         "deploy-99",
		Categories: []Category{CategoryDeploymentManifest},
		NotBefore:  testTime.Add(-time.Minute),
		NotAfter:   testTime.Add(time.Minute),
	})

	ev, err := Evaluate(baseline, current, auth, testTime, 2)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if ev.HasDrift() {
		t.Fatalf("authorised deploy must not alarm, got drift: %+v", ev.Drift)
	}
	if !ev.Rebaselined() {
		t.Fatal("authorised change must produce a new baseline")
	}
	if ev.NextBaseline.Version != 2 {
		t.Errorf("next baseline version = %d, want 2", ev.NextBaseline.Version)
	}
	if len(ev.Authorized) != 1 || ev.Authorized[0].AuthorizationID != "deploy-99" {
		t.Fatalf("expected one authorised delta by deploy-99, got %+v", ev.Authorized)
	}
	// The new baseline now matches the deployed state: re-evaluating is clean.
	ev2, _ := Evaluate(*ev.NextBaseline, current, auth, testTime, 3)
	if ev2.HasDrift() || ev2.Rebaselined() {
		t.Fatalf("re-evaluation after re-baseline should be clean, got %+v", ev2)
	}
}

// TestEvaluateOutOfBandMutationDrifts proves the second acceptance criterion:
// an out-of-band mutation with no authorisation produces a drift finding.
func TestEvaluateOutOfBandMutationDrifts(t *testing.T) {
	baseline := mustManifest(t, 1, sampleState(CategorySecurityPolicy, "egress", "deny-all"))
	current := mustManifest(t, 1, sampleState(CategorySecurityPolicy, "egress", "allow-all"))

	// No authorisation in effect.
	ev, err := Evaluate(baseline, current, NewStaticAuthorizer(), testTime, 2)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !ev.HasDrift() || len(ev.Drift) != 1 {
		t.Fatalf("out-of-band mutation must drift, got %+v", ev.Drift)
	}
	if ev.Drift[0].Type != ChangeModified || ev.Drift[0].Key != "egress" {
		t.Errorf("unexpected drift: %+v", ev.Drift[0])
	}
	if ev.Rebaselined() {
		t.Fatal("unauthorised drift must not re-baseline")
	}
}

func TestEvaluateMixedAuthorizedAndDrift(t *testing.T) {
	baseline := mustManifest(t, 1,
		sampleState(CategoryAppConfig, "approved", "1"),
		sampleState(CategoryIdentityPermissions, "role/ci", "read"),
	)
	current := mustManifest(t, 1,
		sampleState(CategoryAppConfig, "approved", "2"),              // authorised
		sampleState(CategoryIdentityPermissions, "role/ci", "admin"), // NOT authorised
	)
	auth := NewStaticAuthorizer(AuthorizedChange{
		ID:   "cfg-push",
		Keys: []string{"approved"},
	})

	ev, err := Evaluate(baseline, current, auth, testTime, 2)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if len(ev.Authorized) != 1 || ev.Authorized[0].Key != "approved" {
		t.Fatalf("expected app_config/approved authorised, got %+v", ev.Authorized)
	}
	if len(ev.Drift) != 1 || ev.Drift[0].Key != "role/ci" {
		t.Fatalf("expected identity drift, got %+v", ev.Drift)
	}
	// The re-baseline folds in the authorised change but preserves the drifted
	// baseline entry, so the privilege drift keeps being reported.
	ev2, _ := Evaluate(*ev.NextBaseline, current, auth, testTime, 3)
	if len(ev2.Drift) != 1 || ev2.Drift[0].Key != "role/ci" {
		t.Fatalf("drift must persist across re-baseline, got %+v", ev2.Drift)
	}
}

func TestEvaluateAuthorizerFailureIsFailClosed(t *testing.T) {
	baseline := mustManifest(t, 1, sampleState(CategoryAppConfig, "k", "old"))
	current := mustManifest(t, 1, sampleState(CategoryAppConfig, "k", "new"))
	auth := NewStaticAuthorizer(AuthorizedChange{ID: "would-cover", Keys: []string{"k"}})
	auth.Fail(errors.New("authoriser unreachable"))

	ev, err := Evaluate(baseline, current, auth, testTime, 2)
	if err == nil {
		t.Fatal("authoriser failure must be surfaced as an error (uncertainty)")
	}
	if !ev.HasDrift() || len(ev.Authorized) != 0 {
		t.Fatalf("on authoriser failure all changes are drift, got drift=%+v auth=%+v", ev.Drift, ev.Authorized)
	}
	if ev.Rebaselined() {
		t.Fatal("must not re-baseline when authorisation is unknown")
	}
}

func TestEvaluateNoChangeIsClean(t *testing.T) {
	m := mustManifest(t, 1, sampleState(CategoryAppConfig, "k", "v"))
	ev, err := Evaluate(m, m, NewStaticAuthorizer(), testTime, 2)
	if err != nil || ev.HasDrift() || ev.Rebaselined() {
		t.Fatalf("identical state should be clean, got %+v err=%v", ev, err)
	}
}
