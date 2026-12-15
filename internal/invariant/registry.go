package invariant

import (
	"fmt"
	"sort"
	"sync"
)

// Registry is a concurrency-safe collection of invariants keyed by ID. It is the
// catalogue an evaluator draws from: register the invariants that protect an
// environment once, then select the ones applicable to each subject.
//
// Registration is deterministic and fail-closed: a duplicate ID is an error, not
// a silent overwrite, so one invariant can never shadow another by accident.
type Registry struct {
	mu   sync.RWMutex
	byID map[string]Invariant
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byID: map[string]Invariant{}}
}

// Register adds an invariant. It returns an error if the ID is already
// registered, so the catalogue cannot hold two invariants under one ID.
func (r *Registry) Register(inv Invariant) error {
	if inv.ID() == "" {
		return invalidInvariant("cannot register invariant with empty id")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[inv.ID()]; ok {
		return fmt.Errorf("%w: duplicate id %q", ErrInvalidInvariant, inv.ID())
	}
	r.byID[inv.ID()] = inv
	return nil
}

// MustRegister registers each invariant and panics on the first error. It is for
// wiring a fixed, compile-time library at startup.
func (r *Registry) MustRegister(invs ...Invariant) {
	for _, inv := range invs {
		if err := r.Register(inv); err != nil {
			panic(err)
		}
	}
}

// Get returns the invariant with the given ID.
func (r *Registry) Get(id string) (Invariant, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	inv, ok := r.byID[id]
	return inv, ok
}

// Len returns how many invariants are registered.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byID)
}

// All returns every registered invariant in a stable order (by ID). It is a
// fresh slice on each call.
func (r *Registry) All() []Invariant {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Invariant, 0, len(r.byID))
	for _, inv := range r.byID {
		out = append(out, inv)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

// Applicable returns, in stable ID order, the invariants whose target kind
// matches the subject's kind. These are exactly the invariants an evaluator
// should run against the subject.
func (r *Registry) Applicable(s Subject) []Invariant {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Invariant
	for _, inv := range r.byID {
		if inv.AppliesTo(s) {
			out = append(out, inv)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}
