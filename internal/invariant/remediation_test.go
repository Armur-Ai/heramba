package invariant

import "testing"

func TestRemediationStatusValid(t *testing.T) {
	valid := []RemediationStatus{
		RemediationOpen, RemediationAcknowledged, RemediationInProgress,
		RemediationResolved, RemediationRiskAccepted, RemediationSuppressed,
	}
	for _, s := range valid {
		if !s.Valid() {
			t.Errorf("%q reported invalid", s)
		}
		if s.String() != string(s) {
			t.Errorf("String mismatch for %q", s)
		}
	}
	if RemediationStatus("bogus").Valid() {
		t.Error("bogus status reported valid")
	}
}

func TestRemediationTerminal(t *testing.T) {
	terminal := map[RemediationStatus]bool{
		RemediationOpen:         false,
		RemediationAcknowledged: false,
		RemediationInProgress:   false,
		RemediationResolved:     true,
		RemediationRiskAccepted: true,
		RemediationSuppressed:   true,
	}
	for s, want := range terminal {
		if s.Terminal() != want {
			t.Errorf("%q Terminal() = %v, want %v", s, s.Terminal(), want)
		}
	}
}
