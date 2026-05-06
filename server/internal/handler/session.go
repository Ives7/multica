package handler

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/multica-ai/multica/server/internal/auth/session"
)

// SessionListResponse is GET /api/me/sessions.
type SessionListResponse struct {
	Sessions []session.SessionInfo `json:"sessions"`
}

// RevokeOthersResponse is POST /api/me/sessions/revoke-others.
type RevokeOthersResponse struct {
	Revoked int `json:"revoked"`
}

// ListMySessions returns every active session for the caller. The full
// sid is never returned — only the first 8 chars (sid_prefix). is_current
// is set on the row whose sid matches the request's session.
func (h *Handler) ListMySessions(w http.ResponseWriter, r *http.Request) {
	userID, ok := requireUserID(w, r)
	if !ok {
		return
	}
	if h.SessionStore == nil {
		writeError(w, http.StatusServiceUnavailable, "session store unavailable")
		return
	}
	current := currentSID(r)
	sessions, err := h.SessionStore.ListByUser(r.Context(), userID, current)
	if err != nil {
		if errors.Is(err, session.ErrStoreUnavailable) {
			writeError(w, http.StatusServiceUnavailable, "session store unavailable")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list sessions")
		return
	}
	writeJSON(w, http.StatusOK, SessionListResponse{Sessions: sessions})
}

// RevokeOtherSessions terminates every session for the caller EXCEPT
// their current one. Used by /settings/sessions "log out other devices".
// PAT-authenticated callers (no current sid) terminate every session.
func (h *Handler) RevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	userID, ok := requireUserID(w, r)
	if !ok {
		return
	}
	if h.SessionStore == nil {
		writeError(w, http.StatusServiceUnavailable, "session store unavailable")
		return
	}

	var except *string
	if cur := currentSID(r); cur != "" {
		except = &cur
	}
	deleted, err := h.SessionStore.DeleteAllForUser(r.Context(), userID, except)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke sessions")
		return
	}
	writeJSON(w, http.StatusOK, RevokeOthersResponse{Revoked: deleted})
}

// RevokeMySession terminates a specific session by its prefix. Path:
// DELETE /api/me/sessions/{sidPrefix}. The prefix is matched against the
// caller's reverse index — a user cannot revoke another user's session
// even if they guess the prefix.
func (h *Handler) RevokeMySession(w http.ResponseWriter, r *http.Request) {
	userID, ok := requireUserID(w, r)
	if !ok {
		return
	}
	prefix := chi.URLParam(r, "sidPrefix")
	if prefix == "" {
		writeError(w, http.StatusBadRequest, "sidPrefix required")
		return
	}
	if h.SessionStore == nil {
		writeError(w, http.StatusServiceUnavailable, "session store unavailable")
		return
	}
	deleted, err := h.SessionStore.DeleteByPrefix(r.Context(), userID, prefix)
	if err != nil {
		if errors.Is(err, session.ErrInvalidSID) {
			writeError(w, http.StatusBadRequest, "prefix too short")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to revoke session")
		return
	}
	if !deleted {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
