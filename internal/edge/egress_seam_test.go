package edge

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/Armur-Ai/heramba/internal/config"
	"github.com/Armur-Ai/heramba/internal/egress"
	"github.com/Armur-Ai/heramba/internal/event"
)

// The egress firewall, wired as the edge's upstream dialer, blocks a proxied
// request to a non-allowlisted upstream host and emits a high-signal event;
// an allowlisted upstream passes through.
func TestEgressFirewallGovernsUpstreamDial(t *testing.T) {
	up := newUpstream(t)
	defer up.Close()
	u, _ := url.Parse(up.URL)
	host, _, _ := net.SplitHostPort(u.Host)

	t.Run("blocked when upstream host is not allowlisted", func(t *testing.T) {
		sink := &capSink{}
		cfg := config.Default()
		cfg.Mode = config.ModeProtect
		cfg.Upstream = up.URL
		fw := egress.NewWithMode(egress.ModeEnforce, []string{"nothing.allowed"}, sink, nil)
		e, err := New(cfg, sink, WithUpstreamDialContext(fw.DialContext))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		srv := httptest.NewServer(e.Handler())
		defer srv.Close()

		resp, err := http.Get(srv.URL + "/api/x")
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("a blocked upstream dial should yield 502, got %d", resp.StatusCode)
		}
		if sink.kinds()[event.KindEgressBlocked] < 1 {
			t.Fatalf("expected an egress_blocked event, got %+v", sink.kinds())
		}
	})

	t.Run("allowed when upstream host is allowlisted", func(t *testing.T) {
		sink := &capSink{}
		cfg := config.Default()
		cfg.Mode = config.ModeProtect
		cfg.Upstream = up.URL
		fw := egress.NewWithMode(egress.ModeEnforce, []string{host}, sink, nil)
		e, err := New(cfg, sink, WithUpstreamDialContext(fw.DialContext))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		srv := httptest.NewServer(e.Handler())
		defer srv.Close()

		resp, err := http.Get(srv.URL + "/api/x")
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("an allowlisted upstream should pass, got %d", resp.StatusCode)
		}
		if sink.kinds()[event.KindEgressBlocked] != 0 {
			t.Fatalf("an allowlisted upstream must emit no egress_blocked event, got %+v", sink.kinds())
		}
	})
}
