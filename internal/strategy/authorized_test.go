package strategy

import "testing"

// A zero-value AuthorizedAction is the only kind code outside this package can
// construct, and it must never be considered authorised.
func TestZeroAuthorizedActionIsNotAuthorized(t *testing.T) {
	var aa AuthorizedAction
	if aa.IsAuthorized() {
		t.Fatal("zero-value AuthorizedAction reported as authorised")
	}
	if aa.PolicyVersion() != "" {
		t.Fatalf("zero-value policy version = %q", aa.PolicyVersion())
	}
	if aa.Decision().Verdict != "" {
		t.Fatalf("zero-value decision verdict = %q", aa.Decision().Verdict)
	}
}
