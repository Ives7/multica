package handler

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/multica-ai/multica/server/internal/auth"
	db "github.com/multica-ai/multica/server/pkg/db/generated"
	"github.com/redis/go-redis/v9"
)

// Handoff implements the one-shot nonce protocol used by the desktop
// app and the CLI to receive a long-lived PAT without ever exposing the
// PAT to the URL bar / browser history / deep-link logs.
//
// Flow:
//
//	browser (already logged in)  POST /api/handoff/issue {kind}
//	server                       creates PAT, stashes {pat, userID, kind} at handoff:<nonce>
//	server                       returns {nonce}
//	browser                      redirects via deep link / cli_callback with nonce only
//	desktop / CLI                POST /api/handoff/redeem {nonce}
//	server                       GETDEL handoff:<nonce> — one-shot consumption
//	server                       returns {token, userId}
const (
	handoffPrefix     = "handoff:"
	handoffTTL        = 60 * time.Second
	handoffPATDays    = 90
)

// HandoffStore wraps Redis with the issue/redeem semantics. Kept as an
// explicit type so we can swap to an in-memory implementation in unit
// tests without dragging in a Redis mock.
type HandoffStore struct {
	rdb *redis.Client
}

func NewHandoffStore(rdb *redis.Client) *HandoffStore {
	if rdb == nil {
		return nil
	}
	return &HandoffStore{rdb: rdb}
}

type handoffPayload struct {
	UserID string `json:"userId"`
	Token  string `json:"token"`
	Kind   string `json:"kind"`
}

// IssueHandoffRequest is the body of POST /api/handoff/issue.
type IssueHandoffRequest struct {
	Kind string `json:"kind"`
}

// IssueHandoffResponse is the response body. Nonce is the only thing
// safe to forward through the URL — it does NOT carry the PAT.
type IssueHandoffResponse struct {
	Nonce string `json:"nonce"`
}

// RedeemHandoffRequest is the body of POST /api/handoff/redeem.
type RedeemHandoffRequest struct {
	Nonce string `json:"nonce"`
}

// RedeemHandoffResponse carries the actual PAT. Returned only once,
// only to the caller of /redeem; never echoed back to the browser.
type RedeemHandoffResponse struct {
	Token  string `json:"token"`
	UserID string `json:"userId"`
}

// HandoffIssueNonce mints a new PAT for the current user, stores
// {userID, pat, kind} under a fresh nonce with 60s TTL, and returns
// just the nonce. Authentication: the caller's session sid (set by
// Auth middleware) — only the user themselves can issue a handoff PAT.
func (h *Handler) HandoffIssueNonce(w http.ResponseWriter, r *http.Request) {
	userID, ok := requireUserID(w, r)
	if !ok {
		return
	}

	var req IssueHandoffRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != "desktop" && kind != "cli" {
		writeError(w, http.StatusBadRequest, "kind must be desktop or cli")
		return
	}

	if h.HandoffStore == nil {
		writeError(w, http.StatusServiceUnavailable, "handoff unavailable")
		return
	}

	rawToken, err := auth.GeneratePATToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	prefix := rawToken
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}

	expiresAt := pgtype.Timestamptz{
		Time:  time.Now().Add(handoffPATDays * 24 * time.Hour),
		Valid: true,
	}
	name := "device-" + kind + "-" + time.Now().UTC().Format("20060102-150405")

	if _, err := h.Queries.CreatePersonalAccessToken(r.Context(), db.CreatePersonalAccessTokenParams{
		UserID:      parseUUID(userID),
		Name:        name,
		TokenHash:   auth.HashToken(rawToken),
		TokenPrefix: prefix,
		ExpiresAt:   expiresAt,
		DeviceKind:  pgtype.Text{String: kind, Valid: true},
	}); err != nil {
		slog.Error("handoff issue: create PAT failed", "error", err)
		writeError(w, http.StatusInternalServerError, "failed to issue handoff")
		return
	}

	nonce, err := newHandoffNonce()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate nonce")
		return
	}
	body, err := json.Marshal(handoffPayload{UserID: userID, Token: rawToken, Kind: kind})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encode handoff")
		return
	}
	if err := h.HandoffStore.set(r.Context(), nonce, body); err != nil {
		slog.Error("handoff issue: redis set failed", "error", err)
		writeError(w, http.StatusServiceUnavailable, "handoff unavailable")
		return
	}

	writeJSON(w, http.StatusOK, IssueHandoffResponse{Nonce: nonce})
}

// HandoffRedeem performs GETDEL on the nonce key. No authentication is
// required — the nonce itself is the bearer credential, and it's
// one-shot (GETDEL ensures replay returns 410).
func (h *Handler) HandoffRedeem(w http.ResponseWriter, r *http.Request) {
	var req RedeemHandoffRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	nonce := strings.TrimSpace(req.Nonce)
	if nonce == "" {
		writeError(w, http.StatusBadRequest, "nonce is required")
		return
	}

	if h.HandoffStore == nil {
		writeError(w, http.StatusServiceUnavailable, "handoff unavailable")
		return
	}

	raw, err := h.HandoffStore.consume(r.Context(), nonce)
	if err != nil {
		if errors.Is(err, redis.Nil) {
			// Already consumed or never existed (or TTL'd out). 410
			// Gone is the appropriate answer — the resource existed
			// but is no longer available.
			writeError(w, http.StatusGone, "handoff already used or expired")
			return
		}
		slog.Error("handoff redeem: redis getdel failed", "error", err)
		writeError(w, http.StatusServiceUnavailable, "handoff unavailable")
		return
	}

	var p handoffPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		writeError(w, http.StatusInternalServerError, "corrupt handoff")
		return
	}

	writeJSON(w, http.StatusOK, RedeemHandoffResponse{
		Token:  p.Token,
		UserID: p.UserID,
	})
}

func newHandoffNonce() (string, error) {
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

func (s *HandoffStore) set(ctx context.Context, nonce string, body []byte) error {
	return s.rdb.Set(ctx, handoffPrefix+nonce, body, handoffTTL).Err()
}

func (s *HandoffStore) consume(ctx context.Context, nonce string) ([]byte, error) {
	return s.rdb.GetDel(ctx, handoffPrefix+nonce).Bytes()
}
