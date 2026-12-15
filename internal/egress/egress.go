// Package egress is a callback/egress firewall. It enforces a deny-by-default
// allowlist on outbound connections made on the protected app's behalf, so an
// injected payload cannot phone home, exfiltrate, or fetch an out-of-band
// callback (the backbone of SSRF/OOB and agent data-exfil). A blocked attempt
// is a high-signal detection event.
//
// It has three modes so it can be wired at any posture (H3-ENF-03):
//
//   - ModeOff — pure pass-through: no checks, no events (observe-silent/disabled).
//   - ModeObserve — logs-not-blocks: an out-of-policy host STILL dials, but
//     emits a high-signal event so operators see what a deny-by-default policy
//     WOULD block before they arm it. This is the OBSERVE-safe posture.
//   - ModeEnforce — deny-by-default: an out-of-policy host is blocked and emits
//     the event. This is also a containment primitive — tightening the allowlist
//     restricts where the protected path may reach.
package egress

import (
	"context"
	"fmt"
	"net"

	"github.com/Armur-Ai/heramba/internal/alert"
	"github.com/Armur-Ai/heramba/internal/event"
)

// Mode is the firewall's posture.
type Mode int

const (
	// ModeOff is a pure pass-through: every dial is allowed and nothing is
	// emitted. It is the disabled posture.
	ModeOff Mode = iota
	// ModeObserve checks every dial against the allowlist and emits an event for
	// an out-of-policy host, but STILL dials it (logs-not-blocks). It never
	// alters outbound connectivity — the OBSERVE-safe posture.
	ModeObserve
	// ModeEnforce denies an out-of-policy host (deny-by-default) and emits the
	// event. This is the containment posture.
	ModeEnforce
)

// DialFunc is the signature of a context-aware dialer (matches net.Dialer.DialContext).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Firewall enforces an egress allowlist at a configured posture and reports
// out-of-policy attempts.
type Firewall struct {
	mode    Mode
	allowed map[string]bool
	sink    alert.Sink
	base    DialFunc
}

// New builds a firewall in enforce (enabled=true) or off (enabled=false) mode.
// It is retained for existing callers; prefer NewWithMode to select observe.
func New(enabled bool, allowedHosts []string, sink alert.Sink, base DialFunc) *Firewall {
	mode := ModeOff
	if enabled {
		mode = ModeEnforce
	}
	return NewWithMode(mode, allowedHosts, sink, base)
}

// NewWithMode builds a firewall at an explicit posture. base is the underlying
// dialer (nil => net.Dialer); a nil sink discards events.
func NewWithMode(mode Mode, allowedHosts []string, sink alert.Sink, base DialFunc) *Firewall {
	set := make(map[string]bool, len(allowedHosts))
	for _, h := range allowedHosts {
		if h != "" {
			set[h] = true
		}
	}
	if sink == nil {
		sink = alert.Discard
	}
	if base == nil {
		base = (&net.Dialer{}).DialContext
	}
	return &Firewall{mode: mode, allowed: set, sink: sink, base: base}
}

// Mode returns the firewall's posture.
func (f *Firewall) Mode() Mode { return f.mode }

// Allowed reports whether a host is on the allowlist. In ModeOff every host is
// allowed (the firewall is disabled).
func (f *Firewall) Allowed(host string) bool {
	if f.mode == ModeOff {
		return true
	}
	return f.allowed[host]
}

// BlockedError is returned when a dial is denied by policy (ModeEnforce only).
type BlockedError struct{ Host string }

func (e *BlockedError) Error() string {
	return fmt.Sprintf("egress: host %q is not on the allowlist", e.Host)
}

// DialContext applies the firewall's posture: it passes through in ModeOff,
// logs-but-dials an out-of-policy host in ModeObserve, and blocks+reports it in
// ModeEnforce. An allowlisted host always dials.
func (f *Firewall) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if f.mode == ModeOff {
		return f.base(ctx, network, addr)
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if !f.allowed[host] {
		switch f.mode {
		case ModeEnforce:
			f.emit(host, addr, "blocked out-of-policy outbound connection", "enforce", "blocked")
			return nil, &BlockedError{Host: host}
		case ModeObserve:
			f.emit(host, addr, "observed out-of-policy outbound connection (not blocked)", "observe", "observed")
			// logs-not-blocks: fall through to dial.
		}
	}
	return f.base(ctx, network, addr)
}

// emit reports an out-of-policy outbound attempt into the evidence pipeline.
func (f *Firewall) emit(host, addr, detail, mode, action string) {
	_ = f.sink.Emit(event.New(event.KindEgressBlocked, event.SeverityHigh, "app", addr, detail).
		WithLabel("host", host).
		WithLabel("egress_mode", mode).
		WithLabel("action", action))
}
