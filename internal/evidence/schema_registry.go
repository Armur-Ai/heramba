package evidence

import "github.com/Armur-Ai/heramba/internal/event"

// Versioned schema registry + migration rules (H1-EVT-02).
//
// The store persists a schema version on every record. When a newer binary
// reads an older log it must not guess: it runs the record through a chain of
// one-step migrations until it reaches the current SchemaVersion, then validates
// the result. A record newer than the reader, or older than MinSchemaVersion, is
// out of range and skipped (fail-honest, never silently reinterpreted).
//
// Backward reading in the other direction is free: an older reader unmarshals a
// newer record and ignores the fields it does not recognise (standard JSON
// behaviour), which is exactly why additive field changes are safe.

// supportedSchema reports whether a version is one this binary can read, i.e.
// within [MinSchemaVersion, SchemaVersion].
func supportedSchema(v int) bool { return v >= MinSchemaVersion && v <= SchemaVersion }

// eventStep advances a decoded SecurityEvent exactly one schema version. The map
// is keyed by the *from* version.
type eventStep func(*SecurityEvent)

var eventMigrations = map[int]eventStep{
	1: migrateEventV1toV2,
}

// migrateEventV1toV2 upgrades a pre-canonical (v1) event. The new fields are
// optional, so the only real work is a best-effort enrichment: derive the event
// category from the detection kind when a v1 record left it unset, then stamp
// the current schema. Enrichment never overwrites a value the record already had.
func migrateEventV1toV2(e *SecurityEvent) {
	if e.EventCategory == CatUnknown {
		e.EventCategory = categoryForKind(e.Kind)
	}
	e.Schema = 2
}

// MigrateEvent advances a SecurityEvent from its on-record schema to the current
// one. It returns an error if the version is out of the supported range or a
// step is missing (so a gap in the registry fails closed rather than passing a
// half-migrated record downstream).
func MigrateEvent(e SecurityEvent) (SecurityEvent, error) {
	if e.Schema > SchemaVersion {
		return e, invalid("event schema %d is newer than this reader (%d)", e.Schema, SchemaVersion)
	}
	if e.Schema < MinSchemaVersion {
		return e, invalid("event schema %d is older than minimum readable (%d)", e.Schema, MinSchemaVersion)
	}
	for e.Schema < SchemaVersion {
		step, ok := eventMigrations[e.Schema]
		if !ok {
			return e, invalid("no migration registered from event schema %d", e.Schema)
		}
		from := e.Schema
		step(&e)
		if e.Schema <= from {
			return e, invalid("event migration from schema %d did not advance", from)
		}
	}
	return e, nil
}

// restampCurrent advances a structurally-unchanged record (Fact, Hypothesis,
// Relationship) to the current schema. These types have had no shape change
// across the supported range, so migration is a validated re-stamp.
func restampCurrent(from int) (int, error) {
	if !supportedSchema(from) {
		return from, invalid("schema %d out of readable range [%d,%d]", from, MinSchemaVersion, SchemaVersion)
	}
	return SchemaVersion, nil
}

// categoryForKind maps a detection kind to its canonical event category, used by
// migration (and available to producers) so the category field is populated
// consistently.
func categoryForKind(k event.Kind) EventCategory {
	switch k {
	case event.KindDecoyHit, event.KindCanaryTriggered, event.KindCounterDeployed:
		return CatDeception
	case event.KindEgressBlocked:
		return CatEgress
	case event.KindIntegrityDrift, event.KindInvariantViolation:
		return CatIntegrity
	case event.KindAgenticTraffic, event.KindProbe, event.KindRateLimited:
		return CatApplication
	default:
		return CatUnknown
	}
}
