package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Idempotent ingestion (H1-EVT-04).
//
// A real telemetry stream delivers the same logical event more than once:
// retried deliveries, overlapping collection windows, at-least-once queues, and
// clocks that let a "later" record arrive first. The intelligence plane must
// converge on one logical event regardless, or correlation and fusion will
// double-count and confidence will inflate (the headline fusion risk, §12).
//
// This is achieved with a content-derived dedup key and a stable, deterministic
// ID. The key and ID depend only on *what was observed* and *when it happened*
// (observed time, truncated to the second) — never on arrival order or ingest
// time — so a duplicate, a delayed copy, and an out-of-order copy all collapse
// onto the same stored event.

// DedupKey derives a stable key for the logical event an observation represents.
// When the sensor supplied a raw reference it is authoritative (one raw artifact
// = one event); otherwise the key is content-addressed over the fields that
// identify the observation, with the observation time truncated to the second so
// sub-second jitter between duplicate deliveries does not defeat dedup.
func DedupKey(e SecurityEvent) string {
	sep := "\x1f"
	if e.Provenance.RawRef != "" {
		return "ref" + sep + e.Provenance.Sensor + sep + e.Provenance.RawRef
	}
	obs := e.Provenance.ObservedAt.UTC().Truncate(time.Second).Format(time.RFC3339Nano)
	return "content" + sep +
		e.Tenant + sep +
		e.Provenance.Sensor + sep +
		string(e.Kind) + sep +
		e.SourceKey + sep +
		e.Target + sep +
		string(e.ActionCategory) + sep +
		obs
}

// StableID derives a deterministic event ID from the dedup key, so replaying the
// same logical event mints the same ID rather than a fresh random one. Equal
// logical events therefore collide at the ID level as well as the key level.
func StableID(e SecurityEvent) ID {
	sum := sha256.Sum256([]byte(DedupKey(e)))
	return ID("se_" + hex.EncodeToString(sum[:16]))
}

// Ingest idempotently stores an observation. It assigns the event a StableID,
// and if an event with the same dedup key was already ingested it is treated as
// a duplicate: the stored ID is returned with added=false and nothing changes.
// Otherwise the event is validated, stored, and recorded in the dedup index.
//
// A duplicate that fails validation is still rejected (validation runs first),
// so a malformed replay cannot poison the index.
func (s *Store) Ingest(e SecurityEvent) (id ID, added bool, err error) {
	key := DedupKey(e)
	e.ID = StableID(e)
	if err := e.Validate(); err != nil {
		return "", false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.dedup[key]; ok {
		return existing, false, nil
	}
	s.events[e.ID] = e
	s.dedup[key] = e.ID
	if err := s.append(TypeSecurityEvent, e); err != nil {
		// Roll back the in-memory insert so memory and the durable log agree.
		delete(s.events, e.ID)
		delete(s.dedup, key)
		return "", false, err
	}
	return e.ID, true, nil
}

// IngestBatch idempotently ingests a batch and returns how many events were new.
// Replaying the same batch (in any order, with duplicates, or with delayed
// copies) adds nothing the second time: the batch converges to one logical set.
func (s *Store) IngestBatch(events []SecurityEvent) (added int, err error) {
	for _, e := range events {
		_, isNew, ierr := s.Ingest(e)
		if ierr != nil {
			return added, ierr
		}
		if isNew {
			added++
		}
	}
	return added, nil
}
