package integrity

import "time"

// AuthorizedDelta is a change that an authorisation covered: a legitimate,
// expected difference that re-baselines rather than alarms.
type AuthorizedDelta struct {
	Change
	// AuthorizationID is the ID of the authorising change-set, recorded for
	// audit on the re-baseline.
	AuthorizationID string
}

// Evaluation is the result of comparing a snapshot against a baseline and
// classifying each difference as authorised or drift. It also carries the next
// baseline when authorised changes were folded in, so the caller can promote a
// signed, versioned baseline.
type Evaluation struct {
	// At is the evaluation time.
	At time.Time
	// BaseVersion is the version of the baseline that was compared against.
	BaseVersion int
	// Authorized are differences covered by an active authorisation; they are
	// folded into NextBaseline instead of raising evidence.
	Authorized []AuthorizedDelta
	// Drift are unauthorised, out-of-band differences. These become evidence.
	Drift []Change
	// NextBaseline is the re-baselined manifest (unsigned, at the next version)
	// when at least one authorised change was applied; nil otherwise. The caller
	// signs and adopts it. Unauthorised drift is deliberately NOT folded in, so
	// it keeps being reported until it is authorised or the baseline is reset.
	NextBaseline *Manifest
}

// HasDrift reports whether any unauthorised drift was found.
func (e Evaluation) HasDrift() bool { return len(e.Drift) > 0 }

// Rebaselined reports whether authorised changes produced a new baseline.
func (e Evaluation) Rebaselined() bool { return e.NextBaseline != nil }

// Evaluate compares current against baseline, classifies every difference using
// the authoriser's active changes at time at, and (when any change is
// authorised) produces the next baseline at nextVersion.
//
// Fail-closed: if the authoriser returns an error, its changes are treated as
// absent, so every difference is classified as drift, no re-baseline is
// produced, and the error is returned alongside the (drift-only) evaluation for
// the caller to surface as uncertainty. A nil error with drift is an ordinary,
// confident drift result.
func Evaluate(baseline, current Manifest, authorizer ChangeAuthorizer, at time.Time, nextVersion int) (Evaluation, error) {
	ev := Evaluation{At: at, BaseVersion: baseline.Version}
	changes := Diff(baseline, current)
	if len(changes) == 0 {
		return ev, nil
	}

	var active []AuthorizedChange
	var autherr error
	if authorizer != nil {
		active, autherr = authorizer.ActiveChanges(at)
		if autherr != nil {
			active = nil // fail closed: unknown authorisation denies
		}
	}

	for _, c := range changes {
		if id, ok := authorizes(active, c.Ref(), at); ok {
			ev.Authorized = append(ev.Authorized, AuthorizedDelta{Change: c, AuthorizationID: id})
		} else {
			ev.Drift = append(ev.Drift, c)
		}
	}

	if autherr == nil && len(ev.Authorized) > 0 {
		next := applyAuthorized(baseline, current, ev.Authorized, nextVersion, at)
		ev.NextBaseline = &next
	}
	return ev, autherr
}

// applyAuthorized folds the authorised deltas into the baseline, producing a new
// unsigned manifest at nextVersion. Authorised additions/modifications take the
// current fingerprint; authorised removals drop the entry. Everything else —
// including unauthorised drift — is carried over unchanged from the baseline.
func applyAuthorized(baseline, current Manifest, deltas []AuthorizedDelta, nextVersion int, at time.Time) Manifest {
	entries := baseline.index()
	cur := current.index()
	for _, d := range deltas {
		ref := d.Ref()
		switch d.Type {
		case ChangeAdded, ChangeModified:
			if e, ok := cur[ref]; ok {
				entries[ref] = e
			}
		case ChangeRemoved:
			delete(entries, ref)
		}
	}
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		out = append(out, e)
	}
	sortEntries(out)
	return Manifest{
		Schema:    ManifestSchema,
		Version:   nextVersion,
		CreatedAt: at.UTC(),
		Entries:   out,
	}
}
