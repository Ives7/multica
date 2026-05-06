package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/auth/session"
	"github.com/multica-ai/multica/server/internal/middleware"
	db "github.com/multica-ai/multica/server/pkg/db/generated"
)

// supportedLanguages mirrors `SUPPORTED_LOCALES` in packages/core/i18n/types.ts.
// Keep both lists in sync when adding a locale — the user-controlled `language`
// field round-trips through GetMe back into i18n.changeLanguage(), so without
// validation an arbitrary string would persist and echo to every device.
var supportedLanguages = map[string]struct{}{
	"en":      {},
	"zh-Hans": {},
}

// UserResponse is the serialized view of db.User. Email is *string because
// after the Lark migration the column is nullable — Lark accounts may not
// expose an email at all, and we no longer require one for login.
type UserResponse struct {
	ID                      string          `json:"id"`
	Name                    string          `json:"name"`
	Email                   *string         `json:"email"`
	AvatarURL               *string         `json:"avatar_url"`
	Language                *string         `json:"language"`
	OnboardedAt             *string         `json:"onboarded_at"`
	OnboardingQuestionnaire json.RawMessage `json:"onboarding_questionnaire"`
	StarterContentState     *string         `json:"starter_content_state"`
	CreatedAt               string          `json:"created_at"`
	UpdatedAt               string          `json:"updated_at"`
}

func userToResponse(u db.User) UserResponse {
	q := u.OnboardingQuestionnaire
	if len(q) == 0 {
		q = []byte("{}")
	}
	return UserResponse{
		ID:                      uuidToString(u.ID),
		Name:                    u.Name,
		Email:                   textToPtr(u.Email),
		AvatarURL:               textToPtr(u.AvatarUrl),
		Language:                textToPtr(u.Language),
		OnboardedAt:             timestampToPtr(u.OnboardedAt),
		OnboardingQuestionnaire: json.RawMessage(q),
		StarterContentState:     textToPtr(u.StarterContentState),
		CreatedAt:               timestampToString(u.CreatedAt),
		UpdatedAt:               timestampToString(u.UpdatedAt),
	}
}

type UpdateMeRequest struct {
	Name      *string `json:"name"`
	AvatarURL *string `json:"avatar_url"`
	Language  *string `json:"language"`
}

func (h *Handler) GetMe(w http.ResponseWriter, r *http.Request) {
	userID, ok := requireUserID(w, r)
	if !ok {
		return
	}

	user, err := h.Queries.GetUser(r.Context(), parseUUID(userID))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	writeJSON(w, http.StatusOK, userToResponse(user))
}

// Logout deletes the current session from Redis (via the SessionStore)
// and clears the cookies. The response payload includes a redirectTo
// pointing to the Lark authorize endpoint so the client can offer a
// "back to login" link without hard-coding the URL.
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	if h.SessionStore != nil {
		if cookie, err := r.Cookie(auth.AuthCookieName); err == nil && cookie.Value != "" {
			// Best-effort: a Redis miss / TTL'd entry is fine, the
			// cookie clear below makes the session unusable anyway.
			_ = h.SessionStore.Delete(r.Context(), cookie.Value)
		}
	}
	auth.ClearAuthCookies(w)
	writeJSON(w, http.StatusOK, map[string]string{
		"message":    "logged out",
		"redirectTo": "/api/auth/lark/authorize",
	})
}

func (h *Handler) UpdateMe(w http.ResponseWriter, r *http.Request) {
	userID, ok := requireUserID(w, r)
	if !ok {
		return
	}

	var req UpdateMeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	currentUser, err := h.Queries.GetUser(r.Context(), parseUUID(userID))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}

	name := currentUser.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
		if name == "" {
			writeError(w, http.StatusBadRequest, "name is required")
			return
		}
	}

	params := db.UpdateUserParams{
		ID:   currentUser.ID,
		Name: name,
	}
	if req.AvatarURL != nil {
		params.AvatarUrl = pgtype.Text{String: strings.TrimSpace(*req.AvatarURL), Valid: true}
	}
	if req.Language != nil {
		lang := strings.TrimSpace(*req.Language)
		if _, ok := supportedLanguages[lang]; !ok {
			writeError(w, http.StatusBadRequest, "unsupported language")
			return
		}
		params.Language = pgtype.Text{String: lang, Valid: true}
	}

	updatedUser, err := h.Queries.UpdateUser(r.Context(), params)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update user")
		return
	}

	writeJSON(w, http.StatusOK, userToResponse(updatedUser))
}

// currentSID returns the sid of the request, or "" when the request was
// authenticated via PAT. Used by /api/me/sessions to highlight the
// caller's row and by /api/handoff/issue to revoke the issuing session
// if needed.
func currentSID(r *http.Request) string {
	return middleware.SIDFromContext(r.Context())
}

// errSession is returned when a session-store operation fails with the
// generic "store unavailable" sentinel. Handlers translate it into 503.
var errSessionUnavailable = errors.New("session store unavailable")

// _ ensures the alias is referenced even if no handler currently maps it
// (we keep it because future session handlers will share the error).
var _ = errSessionUnavailable

// _ keeps the session import alive in case a future change drops the
// only direct reference (Logout uses a method on h.SessionStore, which
// is typed via the package).
var _ = session.SIDRegex
