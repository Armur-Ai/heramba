package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Armur-Ai/heramba/internal/event"
)

// TestIncidentCommandRendersReport drives the `heramba incident` command
// end-to-end: a capture with a decoy hit is lifted into evidence, the shadow
// decision path proposes bounded actions, and the assembled incident report is
// written out with the investigation timeline and the proposed actions.
func TestIncidentCommandRendersReport(t *testing.T) {
	capture := writeCapture(t, []event.Event{
		event.Deception(event.KindDecoyHit, "203.0.113.5", "/.env", "decoy probe"),
		event.New(event.KindProbe, event.SeverityHigh, "203.0.113.5", "/admin", "probing"),
	})
	out := filepath.Join(t.TempDir(), "incident.md")

	runIncident([]string{"--title", "decoy enumeration", "--out", out, capture})

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read incident report: %v", err)
	}
	report := string(data)
	for _, want := range []string{
		"Incident",
		"decoy enumeration",
		"Investigation timeline",
		"Actions — blast radius & reversibility",
		"203.0.113.5",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("incident report missing %q\n---\n%s", want, report)
		}
	}
}

// TestIncidentCommandJSON renders the machine-readable form.
func TestIncidentCommandJSON(t *testing.T) {
	capture := writeCapture(t, []event.Event{
		event.Deception(event.KindCanaryTriggered, "198.51.100.7", "tok-abc", "canary used"),
	})
	out := filepath.Join(t.TempDir(), "incident.json")

	runIncident([]string{"--json", "--out", out, capture})

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read incident json: %v", err)
	}
	s := string(data)
	if !strings.Contains(s, "\"entries\"") || !strings.Contains(s, "198.51.100.7") {
		t.Fatalf("incident json missing expected fields:\n%s", s)
	}
}
