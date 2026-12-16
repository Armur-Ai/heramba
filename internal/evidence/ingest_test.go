package evidence

import (
	"sync"
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
)

func obsEvent(sensor, src, target string, kind event.Kind, at time.Time, rawRef string) SecurityEvent {
	e := NewSecurityEvent(kind, event.SeverityMedium, src,
		Provenance{Sensor: sensor, RawRef: rawRef, ObservedAt: at, RecordedAt: time.Now().UTC()})
	e.Target = target
	e.Confidence = 0.5
	return e
}

// TestReplayBatchTwiceYieldsOneSet is the H1-EVT-04 acceptance test: replaying a
// batch twice yields one logical event set.
func TestReplayBatchTwiceYieldsOneSet(t *testing.T) {
	base := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	batch := []SecurityEvent{
		obsEvent("edge", "198.51.100.1", "/.env", event.KindDecoyHit, base, "req-1"),
		obsEvent("auth", "198.51.100.1", "", event.KindProbe, base.Add(time.Second), "auth-7"),
		obsEvent("net", "198.51.100.2", "evil.test", event.KindEgressBlocked, base.Add(2*time.Second), ""),
	}
	s := NewStore()
	added1, err := s.IngestBatch(batch)
	if err != nil {
		t.Fatalf("first ingest: %v", err)
	}
	added2, err := s.IngestBatch(batch)
	if err != nil {
		t.Fatalf("replay ingest: %v", err)
	}
	if added1 != 3 || added2 != 0 {
		t.Fatalf("expected 3 then 0, got %d then %d", added1, added2)
	}
	if n, _, _, _ := s.Counts(); n != 3 {
		t.Fatalf("store should hold 3 logical events, holds %d", n)
	}
}

// TestDuplicateDelayedOutOfOrderCollapse: the same logical event arriving again
// delayed (later recorded) and out of order collapses onto one stored event with
// a stable ID.
func TestDuplicateDelayedOutOfOrderCollapse(t *testing.T) {
	obs := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	// Same observation, three different arrivals (jittered sub-second, later
	// recorded, reordered) — all should map to one event.
	a := obsEvent("edge", "10.0.0.5", "/admin", event.KindProbe, obs.Add(200*time.Millisecond), "")
	a.Provenance.RecordedAt = obs
	b := obsEvent("edge", "10.0.0.5", "/admin", event.KindProbe, obs.Add(700*time.Millisecond), "")
	b.Provenance.RecordedAt = obs.Add(5 * time.Minute) // delayed delivery
	c := obsEvent("edge", "10.0.0.5", "/admin", event.KindProbe, obs, "")

	s := NewStore()
	id1, new1, _ := s.Ingest(a)
	id2, new2, _ := s.Ingest(b)
	id3, new3, _ := s.Ingest(c)

	if !new1 || new2 || new3 {
		t.Fatalf("only the first should be new, got %v %v %v", new1, new2, new3)
	}
	if id1 != id2 || id2 != id3 {
		t.Fatalf("stable IDs diverged: %q %q %q", id1, id2, id3)
	}
	if n, _, _, _ := s.Counts(); n != 1 {
		t.Fatalf("expected 1 stored event, got %d", n)
	}
}

// TestStableIDDeterministic: the same logical event always mints the same ID.
func TestStableIDDeterministic(t *testing.T) {
	at := time.Now().UTC()
	e1 := obsEvent("edge", "1.2.3.4", "/x", event.KindProbe, at, "r1")
	e2 := obsEvent("edge", "1.2.3.4", "/x", event.KindProbe, at, "r1")
	if StableID(e1) != StableID(e2) {
		t.Fatal("stable ID not deterministic for identical observations")
	}
	e3 := obsEvent("edge", "1.2.3.4", "/y", event.KindProbe, at, "r2")
	if StableID(e1) == StableID(e3) {
		t.Fatal("different observations must not share a stable ID")
	}
}

// TestIdempotentIngestionConcurrent exercises the dedup path under concurrency
// (run with -race): many goroutines replay an overlapping set; exactly the
// distinct events survive and no race occurs.
func TestIdempotentIngestionConcurrent(t *testing.T) {
	base := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	const distinct = 50
	batch := make([]SecurityEvent, distinct)
	for i := range batch {
		batch[i] = obsEvent("edge", "10.0.0.1", "/p", event.KindProbe, base.Add(time.Duration(i)*time.Second), "")
	}
	s := NewStore()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := 0; r < 3; r++ {
				_, _ = s.IngestBatch(batch)
			}
		}()
	}
	wg.Wait()
	if n, _, _, _ := s.Counts(); n != distinct {
		t.Fatalf("expected %d distinct events after concurrent replays, got %d", distinct, n)
	}
}
