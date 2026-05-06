package session

import "errors"

// ErrStoreUnavailable is returned when Redis is reachable in principle but
// rejected the operation (timeout, connection refused, OOM). Callers
// surface this as 503 with Retry-After so the client renders a "service
// unavailable" page rather than initiating an OAuth round-trip into a
// broken session store.
var ErrStoreUnavailable = errors.New("session store unavailable")

// ErrInvalidSID is returned when a sid does not match SIDRegex. The auth
// middleware uses it to reject malformed cookies before issuing any Redis
// command, but Get/Touch/Delete also defend against it because library
// callers may not pre-validate.
var ErrInvalidSID = errors.New("invalid sid format")

// ErrNotFound is returned when no session exists at session:<sid>. The
// auth middleware translates this to 401 SESSION_NOT_FOUND and clears
// the cookie so the next request re-runs the OAuth flow with a clean
// state.
var ErrNotFound = errors.New("session not found")
