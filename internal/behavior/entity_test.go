package behavior

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

func ev(src string, refs evidence.Refs, attrs map[string]string) evidence.SecurityEvent {
	e := evidence.NewSecurityEvent(event.KindProbe, event.SeverityLow, src,
		evidence.Provenance{Sensor: "test", ObservedAt: time.Now().UTC()})
	e.Refs = refs
	for k, v := range attrs {
		e = e.WithAttr(k, v)
	}
	return e
}

// TestResolveNeverCollapsesToIP is the core H1-BEH-01 guarantee: when an identity
// signal exists the entity is keyed by it, NOT by the transport source; the IP
// is used only as a last resort and is then marked weak.
func TestResolveNeverCollapsesToIP(t *testing.T) {
	ip := "203.0.113.4"

	// Authenticated user: keyed by identity, not IP, not weak.
	got := Resolve(ev(ip, evidence.Refs{Identity: "alice"}, map[string]string{"identity_kind": "user"}))
	if got.Kind != EntityUser || got.Key != "alice" || got.Weak {
		t.Fatalf("user should key on identity: %+v", got)
	}
	if got.Key == ip {
		t.Fatal("entity collapsed into IP")
	}

	// AI agent sharing the same IP resolves to a DIFFERENT entity — same IP, two
	// distinct entities, never merged.
	agent := Resolve(ev(ip, evidence.Refs{Identity: "planner-7"}, map[string]string{"identity_kind": "ai_agent"}))
	if agent.Kind != EntityAIAgent || agent.String() == got.String() {
		t.Fatalf("distinct entities on one IP must not merge: %s vs %s", agent, got)
	}

	// Service ref -> workload (or service account with a hint).
	wl := Resolve(ev(ip, evidence.Refs{Service: "payments-api"}, nil))
	if wl.Kind != EntityWorkload || wl.Key != "payments-api" {
		t.Fatalf("service should key on workload: %+v", wl)
	}
	sa := Resolve(ev(ip, evidence.Refs{Service: "backup"}, map[string]string{"identity_kind": "service_account"}))
	if sa.Kind != EntityServiceAccount {
		t.Fatalf("service_account hint ignored: %+v", sa)
	}

	// Session only -> session entity.
	ss := Resolve(ev(ip, evidence.Refs{Session: "sess-xyz"}, nil))
	if ss.Kind != EntitySession || ss.Key != "sess-xyz" {
		t.Fatalf("session entity wrong: %+v", ss)
	}

	// No identity at all -> transport fallback, explicitly weak.
	ext := Resolve(ev(ip, evidence.Refs{}, nil))
	if ext.Kind != EntityExternalClient || ext.Key != ip || !ext.Weak {
		t.Fatalf("unidentified client should be weak transport-keyed: %+v", ext)
	}
}

// TestResolveEmptyIsUnknown: an event with no key resolves to an invalid entity
// the caller can skip, rather than an invented one.
func TestResolveEmptyIsUnknown(t *testing.T) {
	got := Resolve(ev("", evidence.Refs{}, nil))
	if got.Valid() {
		t.Fatalf("keyless event should be invalid, got %+v", got)
	}
}

// TestEntityKeyNamespacing: distinct kinds with the same raw key do not collide.
func TestEntityKeyNamespacing(t *testing.T) {
	a := EntityID{Kind: EntityUser, Key: "x"}
	b := EntityID{Kind: EntityServiceAccount, Key: "x"}
	if a.String() == b.String() {
		t.Fatal("different kinds with same key must have distinct namespaced IDs")
	}
}
