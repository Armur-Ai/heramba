package integrity

import (
	"errors"
	"fmt"
	"time"
)

// ErrInvalidState is the sentinel wrapped by every protected-state validation
// failure, so callers can match with errors.Is without string matching.
var ErrInvalidState = errors.New("integrity: invalid protected state")

func invalidState(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidState, fmt.Sprintf(format, args...))
}

// ProtectedState is one watched item: a snapshot of the bytes under a stable
// key within a category. The subsystem hashes Content; it never parses it as
// instructions, so hostile bytes inside a watched config cannot influence
// Heramba's behaviour (invariant 3).
type ProtectedState struct {
	// Category is the protected-state class this item belongs to.
	Category Category
	// Key is a stable, source-assigned identifier for the item within its
	// source (e.g. "k8s/deploy/payments", "iam/role/ci-deployer"). It is the
	// identity used to pair a current snapshot against its baseline entry.
	Key string
	// Content is the raw snapshot bytes. It may be empty (an empty config is a
	// legitimate state). It is treated as opaque, untrusted data.
	Content []byte
	// Labels are optional operator-facing tags (environment, owner). They are
	// metadata only and are not part of the integrity hash.
	Labels map[string]string
	// ObservedAt is when the source read this snapshot.
	ObservedAt time.Time
}

// Validate checks the minimum invariants a protected state must satisfy to be
// baselined or compared: a known category and a non-empty key. Empty content is
// permitted; a missing key is not, because without a stable key a snapshot
// cannot be paired against its baseline.
func (s ProtectedState) Validate() error {
	if !s.Category.Valid() {
		return invalidState("unknown category %q", s.Category)
	}
	if s.Key == "" {
		return invalidState("missing key")
	}
	return nil
}

// Ref is the stable identity of a protected state across snapshots: its category
// plus its key. Two snapshots with the same Ref describe the same item at
// different points in time.
type Ref struct {
	Category Category
	Key      string
}

// Ref returns the state's stable identity.
func (s ProtectedState) Ref() Ref { return Ref{Category: s.Category, Key: s.Key} }

// String renders a Ref as "category/key" for logs and evidence detail.
func (r Ref) String() string { return r.Category.String() + "/" + r.Key }
