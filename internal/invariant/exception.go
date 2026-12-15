package invariant

import (
	"errors"
	"fmt"
	"time"
)

// ErrInvalidException is the sentinel wrapped by every exception-validation
// failure.
var ErrInvalidException = errors.New("invariant: invalid exception")

// Exception is a customer-defined, audited suppression: it declares that a
// specific invariant failing for a specific (or any) subject is a known,
// accepted condition that must NOT alarm. Exceptions are how a customer tells
// Heramba "yes, this looks like a violation, but it is expected here" — a
// migration window, a break-glass account, a legacy workload — without
// weakening the invariant itself or editing the evaluator.
//
// An exception suppresses *alarming* (evidence emission); it never changes an
// invariant's deterministic result. The violation is still computed and
// recorded as suppressed, so the suppression is fully auditable and reversible
// (invariant 10). An exception is scoped, reasoned, approved, and may expire —
// a blanket, reasonless mute is rejected at validation.
type Exception struct {
	// ID is a stable identifier for audit.
	ID string
	// InvariantID names the invariant this exception applies to. It is
	// required: an exception must name the property it excepts, so there is no
	// way to silently suppress every invariant at once.
	InvariantID string
	// SubjectKind, when non-empty, further restricts the exception to subjects
	// of this kind.
	SubjectKind string
	// SubjectID, when non-empty, restricts the exception to this exact subject.
	// Empty means the exception applies to every subject the invariant covers —
	// a deliberate, documented choice best paired with ExpiresAt.
	SubjectID string
	// Reason is the customer's audit justification. Required; it is opaque
	// text, recorded verbatim, never parsed.
	Reason string
	// Approver identifies who authorised the exception. Required for audit.
	Approver string
	// ExpiresAt bounds the exception's life. Zero means it never expires (an
	// open-ended exception, which the UI should surface for periodic review).
	ExpiresAt time.Time
}

// Validate checks that an exception is auditable and scoped: it must name an
// invariant, a reason, and an approver. A nameless or reasonless exception is
// rejected so suppression can never be silent.
func (e Exception) Validate() error {
	if e.ID == "" {
		return fmt.Errorf("%w: missing id", ErrInvalidException)
	}
	if e.InvariantID == "" {
		return fmt.Errorf("%w: exception %q must name an invariant (no blanket suppression)", ErrInvalidException, e.ID)
	}
	if e.Reason == "" {
		return fmt.Errorf("%w: exception %q missing reason", ErrInvalidException, e.ID)
	}
	if e.Approver == "" {
		return fmt.Errorf("%w: exception %q missing approver", ErrInvalidException, e.ID)
	}
	return nil
}

// Active reports whether the exception is in force at now (not yet expired).
func (e Exception) Active(now time.Time) bool {
	return e.ExpiresAt.IsZero() || now.Before(e.ExpiresAt)
}

// Matches reports whether the exception covers a failing invariant for a
// subject at time now. All of invariant ID, subject-kind (if set), subject-ID
// (if set) and active-ness must hold.
func (e Exception) Matches(invariantID string, s Subject, now time.Time) bool {
	if e.InvariantID != invariantID {
		return false
	}
	if e.SubjectKind != "" && e.SubjectKind != s.Kind {
		return false
	}
	if e.SubjectID != "" && e.SubjectID != s.ID {
		return false
	}
	return e.Active(now)
}

// ExceptionSet is a validated collection of exceptions an evaluator consults.
// It is immutable after construction, so the set of suppressions in force is a
// fixed, auditable input to evaluation rather than mutable global state.
type ExceptionSet struct {
	exceptions []Exception
}

// NewExceptionSet validates every exception and returns the set. It fails on
// the first invalid exception, so a malformed suppression never silently takes
// effect.
func NewExceptionSet(exceptions ...Exception) (*ExceptionSet, error) {
	for _, e := range exceptions {
		if err := e.Validate(); err != nil {
			return nil, err
		}
	}
	return &ExceptionSet{exceptions: append([]Exception(nil), exceptions...)}, nil
}

// Match returns the first active exception covering the failing invariant for
// the subject at now, if any. A nil set matches nothing (no exceptions).
func (s *ExceptionSet) Match(invariantID string, subject Subject, now time.Time) (Exception, bool) {
	if s == nil {
		return Exception{}, false
	}
	for _, e := range s.exceptions {
		if e.Matches(invariantID, subject, now) {
			return e, true
		}
	}
	return Exception{}, false
}

// Len reports how many exceptions the set holds.
func (s *ExceptionSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.exceptions)
}
