package ratelimit

import (
	"sync"
	"time"
)

// SourceRestrictor is a dynamic registry of per-source rate restrictions
// installed by the enforcement plane — never by config. Each entry caps one
// source to its own token bucket until an expiry time.
//
// It is distinct from Limiter, the static per-source cap the edge applies to
// ALL traffic in PROTECT mode: entries here exist ONLY because a
// guardrail-kernel-authorised action installed one, each targets a single
// bounded source, and each self-expires. An empty restrictor is a pure no-op,
// which is what keeps it observe-safe — OBSERVE/shadow mints no authorised
// action, so nothing is ever installed and the edge consults an empty registry.
//
// Safe for concurrent use: the edge reads it on the hot path while the executor
// installs/removes entries.
type SourceRestrictor struct {
	now func() time.Time
	mu  sync.Mutex
	r   map[string]*restriction
}

type restriction struct {
	lim   *Limiter
	until time.Time
}

// NewSourceRestrictor returns an empty restrictor (no source is restricted).
func NewSourceRestrictor() *SourceRestrictor {
	return &SourceRestrictor{now: time.Now, r: map[string]*restriction{}}
}

// WithClock overrides the clock (tests).
func (s *SourceRestrictor) WithClock(c func() time.Time) *SourceRestrictor {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.now = c
	s.mu.Unlock()
	return s
}

// Restrict installs (or replaces) a restriction on source, capping it to
// rps/burst until `until`. A zero `until` means no self-expiry (the enforcement
// engine is then solely responsible for Release on expiry). An empty source is
// ignored (nothing is ever global).
func (s *SourceRestrictor) Restrict(source string, rps, burst float64, until time.Time) {
	if s == nil || source == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.r[source] = &restriction{lim: New(rps, burst), until: until}
}

// Release removes any restriction on source and reports whether one was present.
func (s *SourceRestrictor) Release(source string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.r[source]; !ok {
		return false
	}
	delete(s.r, source)
	return true
}

// Allow reports whether a request from source may proceed, consuming a token
// when a live restriction governs it. It returns (allowed, restricted):
// restricted is true only when a live restriction actually governs the source,
// so the edge emits a rate-limited event only when it genuinely enforces. An
// expired restriction is swept and treated as unrestricted. A nil restrictor or
// an unrestricted source always allows.
func (s *SourceRestrictor) Allow(source string) (allowed, restricted bool) {
	if s == nil {
		return true, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.r[source]
	if r == nil {
		return true, false
	}
	if !r.until.IsZero() && !s.now().Before(r.until) {
		delete(s.r, source) // self-expiry: belt-and-suspenders beyond the engine's Tick
		return true, false
	}
	return r.lim.Allow(source), true
}

// Active reports whether a live (unexpired) restriction governs source.
func (s *SourceRestrictor) Active(source string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.r[source]
	if r == nil {
		return false
	}
	if !r.until.IsZero() && !s.now().Before(r.until) {
		delete(s.r, source)
		return false
	}
	return true
}

// Sweep drops every expired restriction and returns how many it removed.
func (s *SourceRestrictor) Sweep() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	n := 0
	for src, r := range s.r {
		if !r.until.IsZero() && !now.Before(r.until) {
			delete(s.r, src)
			n++
		}
	}
	return n
}

// ActiveCount reports how many live restrictions exist, after sweeping expired
// ones.
func (s *SourceRestrictor) ActiveCount() int {
	if s == nil {
		return 0
	}
	s.Sweep()
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.r)
}
