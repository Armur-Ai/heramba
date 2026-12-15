package integrity

import (
	"sync"
	"time"
)

// AuthorizedChange describes a window during which a bounded set of protected
// state is expected to change — a deploy, an approved config push, a reviewed
// permission grant. It is the signal that lets the subsystem re-baseline a
// legitimate change instead of alarming on it.
//
// Scope is deliberately narrow and explicit: an authorised change covers only
// the categories and keys it names, only inside its time window. A blank scope
// is treated as "any within the named categories", never silently "everything",
// so an over-broad authorisation is a visible choice (see Covers).
type AuthorizedChange struct {
	// ID identifies the authorising change-set (deploy id, change-request id).
	// It is recorded on any re-baseline for audit.
	ID string
	// Reason is operator-facing free text. It is metadata only and is never
	// parsed to steer any decision (invariant 3).
	Reason string
	// Categories scopes the change to these categories. Empty means any
	// category (combined with Keys, which then narrows it).
	Categories []Category
	// Keys scopes the change to these exact keys. Empty means any key within
	// the scoped categories.
	Keys []string
	// NotBefore / NotAfter bound the window. A zero NotBefore means "no lower
	// bound"; a zero NotAfter means "no upper bound".
	NotBefore time.Time
	NotAfter  time.Time
}

// Covers reports whether this authorisation applies to ref at time at. All of
// the time window, the category scope, and the key scope must match.
func (c AuthorizedChange) Covers(ref Ref, at time.Time) bool {
	if !c.NotBefore.IsZero() && at.Before(c.NotBefore) {
		return false
	}
	if !c.NotAfter.IsZero() && at.After(c.NotAfter) {
		return false
	}
	if len(c.Categories) > 0 && !containsCategory(c.Categories, ref.Category) {
		return false
	}
	if len(c.Keys) > 0 && !containsString(c.Keys, ref.Key) {
		return false
	}
	return true
}

func containsCategory(cats []Category, want Category) bool {
	for _, c := range cats {
		if c == want {
			return true
		}
	}
	return false
}

func containsString(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

// ChangeAuthorizer is the pluggable hook into a deployment / config-management
// system: it answers "what changes are authorised right now?". Production
// implementations wrap a CI/CD pipeline, a change-management API, or a ticket
// system; tests use StaticAuthorizer.
//
// Fail-closed contract: an error from ActiveChanges means the caller cannot
// confirm authorisation, so every observed change is treated as unauthorised
// drift and the error is surfaced as uncertainty — an authoriser that is down
// never makes drift look approved (invariant 6).
type ChangeAuthorizer interface {
	// ActiveChanges returns the authorisations in effect at time at.
	ActiveChanges(at time.Time) ([]AuthorizedChange, error)
}

// authorizes returns the ID of the authorisation covering ref at at, and true,
// or "" and false if none does.
func authorizes(changes []AuthorizedChange, ref Ref, at time.Time) (string, bool) {
	for _, c := range changes {
		if c.Covers(ref, at) {
			return c.ID, true
		}
	}
	return "", false
}

// StaticAuthorizer is an in-memory ChangeAuthorizer over a mutable list of
// authorisations. It is the config-driven authoriser and the test mock, and is
// safe for concurrent use so a periodic evaluator can read it while an operator
// adds a change.
type StaticAuthorizer struct {
	mu      sync.RWMutex
	changes []AuthorizedChange
	err     error
}

// NewStaticAuthorizer returns an authoriser seeded with the given changes.
func NewStaticAuthorizer(changes ...AuthorizedChange) *StaticAuthorizer {
	cp := make([]AuthorizedChange, len(changes))
	copy(cp, changes)
	return &StaticAuthorizer{changes: cp}
}

// Authorize adds an authorisation window.
func (a *StaticAuthorizer) Authorize(c AuthorizedChange) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.changes = append(a.changes, c)
}

// Clear removes all authorisations.
func (a *StaticAuthorizer) Clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.changes = nil
}

// Fail makes ActiveChanges return err, modelling an unreachable authoriser. A
// nil err restores normal operation.
func (a *StaticAuthorizer) Fail(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.err = err
}

// ActiveChanges returns a copy of the authorisations whose window contains at,
// or the configured error.
func (a *StaticAuthorizer) ActiveChanges(at time.Time) ([]AuthorizedChange, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.err != nil {
		return nil, a.err
	}
	var out []AuthorizedChange
	for _, c := range a.changes {
		if c.NotBefore.IsZero() || !at.Before(c.NotBefore) {
			if c.NotAfter.IsZero() || !at.After(c.NotAfter) {
				out = append(out, c)
			}
		}
	}
	return out, nil
}
