package enforce

import "errors"

// Shared, machine-checkable error sentinels for enforcement adapters. Adapters
// return these so callers (and the contract checker) can branch on the cause
// without string-matching.
var (
	// ErrUnsupportedAction is returned by ValidateAction/Enforce when an adapter
	// is handed an action type it does not handle. Fail-closed: an adapter never
	// silently no-ops an action outside its declared capabilities.
	ErrUnsupportedAction = errors.New("enforce: action type not supported by this adapter")

	// ErrUnboundedScope is returned when an action's scope names zero or more
	// than one subject. Nothing enforceable is ever global.
	ErrUnboundedScope = errors.New("enforce: action scope has no single bounded subject")

	// ErrUnknownToken is returned by Rollback when the rollback token does not
	// correspond to an active enforcement.
	ErrUnknownToken = errors.New("enforce: unknown rollback token")

	// ErrNotConfigured is returned by ValidateConfig when an adapter is missing
	// a dependency it needs to act (fail-closed at wiring time).
	ErrNotConfigured = errors.New("enforce: adapter is not fully configured")
)
