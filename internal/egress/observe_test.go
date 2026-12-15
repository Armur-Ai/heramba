package egress

import (
	"context"
	"testing"

	"github.com/Armur-Ai/heramba/internal/event"
)

// Observe mode logs an out-of-policy host but STILL dials it (never blocks).
func TestObserveLogsButDoesNotBlock(t *testing.T) {
	sink := &capSink{}
	var reached bool
	fw := NewWithMode(ModeObserve, []string{"a.example"}, sink, stubDial(&reached))

	conn, err := fw.DialContext(context.Background(), "tcp", "evil.example:443")
	if err != nil {
		t.Fatalf("observe mode must not block: %v", err)
	}
	_ = conn
	if !reached {
		t.Fatal("observe mode must still reach the base dialer (logs-not-blocks)")
	}
	if len(sink.events) != 1 || sink.events[0].Kind != event.KindEgressBlocked {
		t.Fatalf("observe mode should emit one high-signal event, got %+v", sink.events)
	}
	if got := sink.events[0].Labels["egress_mode"]; got != "observe" {
		t.Fatalf("event should be labelled observe, got %q", got)
	}
	if got := sink.events[0].Labels["action"]; got != "observed" {
		t.Fatalf("event action should be observed, got %q", got)
	}
}

// Observe mode does not emit for an allowlisted host.
func TestObserveSilentForAllowlisted(t *testing.T) {
	sink := &capSink{}
	var reached bool
	fw := NewWithMode(ModeObserve, []string{"a.example"}, sink, stubDial(&reached))
	if _, err := fw.DialContext(context.Background(), "tcp", "a.example:443"); err != nil {
		t.Fatalf("allowlisted host should dial: %v", err)
	}
	if !reached {
		t.Fatal("allowlisted host should reach the base dialer")
	}
	if len(sink.events) != 0 {
		t.Fatalf("observe mode should be silent for an allowlisted host, got %+v", sink.events)
	}
}

func TestModeAccessor(t *testing.T) {
	if New(true, nil, nil, nil).Mode() != ModeEnforce {
		t.Fatal("enabled New should be ModeEnforce")
	}
	if New(false, nil, nil, nil).Mode() != ModeOff {
		t.Fatal("disabled New should be ModeOff")
	}
}
