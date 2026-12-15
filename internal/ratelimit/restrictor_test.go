package ratelimit

import (
	"sync"
	"testing"
	"time"
)

func TestRestrictorEmptyIsNoOp(t *testing.T) {
	var s *SourceRestrictor
	if allowed, restricted := s.Allow("x"); !allowed || restricted {
		t.Fatal("nil restrictor must allow and report unrestricted")
	}
	s = NewSourceRestrictor()
	if allowed, restricted := s.Allow("x"); !allowed || restricted {
		t.Fatal("empty restrictor must allow and report unrestricted")
	}
}

func TestRestrictThrottlesOnlyTheTargetedSource(t *testing.T) {
	now := time.Unix(0, 0)
	s := NewSourceRestrictor().WithClock(func() time.Time { return now })
	s.Restrict("1.2.3.4", 1, 1, now.Add(time.Minute)) // 1 rps, burst 1

	// First request from the restricted source is allowed (burst), second denied.
	if allowed, restricted := s.Allow("1.2.3.4"); !allowed || !restricted {
		t.Fatal("first request should be allowed but reported as restricted")
	}
	if allowed, restricted := s.Allow("1.2.3.4"); allowed || !restricted {
		t.Fatal("second request within the same instant should be throttled")
	}
	// An unrelated source is untouched.
	if allowed, restricted := s.Allow("5.6.7.8"); !allowed || restricted {
		t.Fatal("an unrestricted source must pass freely")
	}
}

func TestRestrictionSelfExpires(t *testing.T) {
	now := time.Unix(0, 0)
	s := NewSourceRestrictor().WithClock(func() time.Time { return now })
	s.Restrict("1.2.3.4", 1, 1, now.Add(time.Minute))
	if !s.Active("1.2.3.4") {
		t.Fatal("restriction should be active before expiry")
	}
	now = now.Add(2 * time.Minute)
	if s.Active("1.2.3.4") {
		t.Fatal("restriction should self-expire after its until time")
	}
	if allowed, restricted := s.Allow("1.2.3.4"); !allowed || restricted {
		t.Fatal("an expired restriction must behave as unrestricted")
	}
	if s.ActiveCount() != 0 {
		t.Fatal("expired restriction should not be counted")
	}
}

func TestReleaseRemovesRestriction(t *testing.T) {
	s := NewSourceRestrictor()
	s.Restrict("1.2.3.4", 1, 1, time.Time{})
	if !s.Release("1.2.3.4") {
		t.Fatal("releasing an active restriction should report true")
	}
	if s.Release("1.2.3.4") {
		t.Fatal("releasing an absent restriction should report false")
	}
	if allowed, restricted := s.Allow("1.2.3.4"); !allowed || restricted {
		t.Fatal("a released source must pass freely")
	}
}

func TestRestrictorConcurrentAccess(t *testing.T) {
	s := NewSourceRestrictor()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			src := "s"
			s.Restrict(src, 10, 10, time.Now().Add(time.Minute))
			_, _ = s.Allow(src)
			s.Active(src)
			if i%2 == 0 {
				s.Release(src)
			}
			s.ActiveCount()
		}(i)
	}
	wg.Wait()
}
