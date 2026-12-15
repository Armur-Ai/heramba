package integrity

import (
	"fmt"
	"sort"
)

// ChangeType classifies how a protected state differs from its baseline.
type ChangeType string

const (
	// ChangeAdded means the item exists now but was not in the baseline.
	ChangeAdded ChangeType = "added"
	// ChangeRemoved means the item was in the baseline but is gone now.
	ChangeRemoved ChangeType = "removed"
	// ChangeModified means the item exists in both but its content hash differs.
	ChangeModified ChangeType = "modified"
)

// Change is a single, exact difference between a baseline and a current
// snapshot. It records the before/after hashes and sizes so evidence can explain
// precisely what differs without ever revealing the watched content itself.
type Change struct {
	Type     ChangeType
	Category Category
	Key      string
	OldHash  string // "" when added
	NewHash  string // "" when removed
	OldSize  int
	NewSize  int
}

// Ref returns the identity of the changed item.
func (c Change) Ref() Ref { return Ref{Category: c.Category, Key: c.Key} }

// shortHash renders a hash for human-readable detail: the first 12 hex chars, or
// "<none>" for an absent side.
func shortHash(h string) string {
	if h == "" {
		return "<none>"
	}
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// Describe returns a precise, content-free explanation of the change, suitable
// for evidence detail. It states exactly what differs (which item, old→new hash
// and size) and never guesses why it happened or who did it.
func (c Change) Describe() string {
	switch c.Type {
	case ChangeAdded:
		return fmt.Sprintf("%s appeared (not in baseline): hash %s, %d bytes",
			c.Ref(), shortHash(c.NewHash), c.NewSize)
	case ChangeRemoved:
		return fmt.Sprintf("%s disappeared (was in baseline): hash %s, %d bytes",
			c.Ref(), shortHash(c.OldHash), c.OldSize)
	case ChangeModified:
		return fmt.Sprintf("%s content changed: hash %s->%s, size %d->%d bytes",
			c.Ref(), shortHash(c.OldHash), shortHash(c.NewHash), c.OldSize, c.NewSize)
	default:
		return fmt.Sprintf("%s changed (%s)", c.Ref(), c.Type)
	}
}

// Diff compares a baseline manifest against a current manifest and returns every
// difference, sorted deterministically (category, key, type). An item present
// and hash-equal in both produces no change. The comparison is on fingerprints
// only, so it is cheap and leaks nothing.
func Diff(baseline, current Manifest) []Change {
	base := baseline.index()
	cur := current.index()

	var changes []Change
	for ref, c := range cur {
		b, ok := base[ref]
		if !ok {
			changes = append(changes, Change{
				Type: ChangeAdded, Category: ref.Category, Key: ref.Key,
				NewHash: c.Hash, NewSize: c.Size,
			})
			continue
		}
		if b.Hash != c.Hash {
			changes = append(changes, Change{
				Type: ChangeModified, Category: ref.Category, Key: ref.Key,
				OldHash: b.Hash, NewHash: c.Hash, OldSize: b.Size, NewSize: c.Size,
			})
		}
	}
	for ref, b := range base {
		if _, ok := cur[ref]; !ok {
			changes = append(changes, Change{
				Type: ChangeRemoved, Category: ref.Category, Key: ref.Key,
				OldHash: b.Hash, OldSize: b.Size,
			})
		}
	}
	sort.SliceStable(changes, func(i, j int) bool {
		if changes[i].Category != changes[j].Category {
			return changes[i].Category < changes[j].Category
		}
		if changes[i].Key != changes[j].Key {
			return changes[i].Key < changes[j].Key
		}
		return changes[i].Type < changes[j].Type
	})
	return changes
}
