package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/auth/session"
	"github.com/multica-ai/multica/server/internal/util"
	db "github.com/multica-ai/multica/server/pkg/db/generated"
)

func uuidToString(u pgtype.UUID) string { return util.UUIDToString(u) }

// Auth middleware validates Personal Access Tokens (Authorization: Bearer
// mul_<...>) or session cookies (multica_auth holding an opaque sid).
// JWTs are no longer accepted — both the email/Resend and Google OAuth
// paths that issued them have been removed.
//
// Token sources (in priority order):
//  1. Authorization: Bearer <mul_token>  — PAT, validated against
//     personal_access_token + Redis cache
//  2. multica_auth cookie  — sid, validated against Redis session store
//
// On the cookie path, state-changing requests must additionally pass the
// CSRF check (X-CSRF-Token header).
//
// Sets X-User-ID on the request for downstream handlers. Touch is async —
// the request never blocks on Redis writes.
func Auth(queries *db.Queries, patCache *auth.PATCache, sessions *session.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 1. Authorization: Bearer mul_<...>
			if authHeader := r.Header.Get("Authorization"); authHeader != "" {
				tokenString := strings.TrimPrefix(authHeader, "Bearer ")
				if tokenString == authHeader {
					writeError(w, http.StatusUnauthorized, "invalid authorization format")
					return
				}
				if !strings.HasPrefix(tokenString, "mul_") {
					// JWTs no longer accepted; daemon tokens (mdt_)
					// belong on /api/daemon routes only.
					writeError(w, http.StatusUnauthorized, "invalid token")
					return
				}
				if !validatePAT(w, r, queries, patCache, tokenString) {
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			// 2. multica_auth cookie (opaque sid)
			cookie, err := r.Cookie(auth.AuthCookieName)
			if err != nil || cookie.Value == "" {
				writeError(w, http.StatusUnauthorized, "missing authorization")
				return
			}
			if !auth.ValidateCSRF(r) {
				writeError(w, http.StatusForbidden, "CSRF validation failed")
				return
			}
			sid := cookie.Value
			if !session.SIDRegex.MatchString(sid) {
				clearCookieAndError(w, http.StatusUnauthorized, "invalid session")
				return
			}
			if sessions == nil {
				// Should not happen in production — bootstrap_check
				// requires Redis. Defensive: 503 rather than panic so
				// the operator gets a clear signal.
				writeError(w, http.StatusServiceUnavailable, "session store not configured")
				return
			}
			payload, err := sessions.Get(r.Context(), sid)
			if err != nil {
				if errors.Is(err, session.ErrStoreUnavailable) {
					w.Header().Set("Retry-After", "5")
					writeError(w, http.StatusServiceUnavailable, "session store unavailable")
					return
				}
				clearCookieAndError(w, http.StatusUnauthorized, "session not found")
				return
			}

			r.Header.Set("X-User-ID", payload.UserID)
			r = r.WithContext(withSID(r.Context(), sid))

			// Sliding TTL refresh — fire-and-forget.
			sessions.Touch(sid, ClientIPForRequest(r), r.UserAgent())

			next.ServeHTTP(w, r)
		})
	}
}

// validatePAT runs the PAT path of the Auth middleware, including cache
// hit short-circuit and last_used_at refresh on miss. Returns false and
// writes an error response on failure; the caller should `return`
// immediately.
func validatePAT(w http.ResponseWriter, r *http.Request, queries *db.Queries, patCache *auth.PATCache, tokenString string) bool {
	hash := auth.HashToken(tokenString)

	if userID, ok := patCache.Get(r.Context(), hash); ok {
		r.Header.Set("X-User-ID", userID)
		return true
	}

	if queries == nil {
		writeError(w, http.StatusUnauthorized, "invalid token")
		return false
	}
	pat, err := queries.GetPersonalAccessTokenByHash(r.Context(), hash)
	if err != nil {
		slog.Warn("auth: invalid PAT", "path", r.URL.Path, "error", err)
		writeError(w, http.StatusUnauthorized, "invalid token")
		return false
	}

	userID := uuidToString(pat.UserID)
	r.Header.Set("X-User-ID", userID)

	var expiresAt time.Time
	if pat.ExpiresAt.Valid {
		expiresAt = pat.ExpiresAt.Time
	}
	patCache.Set(r.Context(), hash, userID, auth.TTLForExpiry(time.Now(), expiresAt))

	go queries.UpdatePersonalAccessTokenLastUsed(context.Background(), pat.ID)
	return true
}

func clearCookieAndError(w http.ResponseWriter, status int, msg string) {
	auth.ClearAuthCookies(w)
	writeError(w, status, msg)
}

// sidContextKey is unexported; controllers reach it via SIDFromContext.
type sidContextKey struct{}

func withSID(ctx context.Context, sid string) context.Context {
	return context.WithValue(ctx, sidContextKey{}, sid)
}

// SIDFromContext returns the sid that authenticated this request, or ""
// if the request was authenticated via PAT (no session). Used by the
// /api/me/sessions list handler to mark the caller's row as
// is_current=true, and by the /api/handoff/issue handler to bind a
// handoff nonce to the issuing session.
func SIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(sidContextKey{}).(string)
	return v
}

// ClientIPForRequest extracts the request's client IP for session
// bookkeeping. Trusts X-Forwarded-For when present (multica is typically
// deployed behind nginx / Cloudfront which set that header). Strict
// left-to-right parsing: take the first non-empty entry, that's the
// original client.
func ClientIPForRequest(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		for _, ip := range strings.Split(xff, ",") {
			ip = strings.TrimSpace(ip)
			if ip != "" {
				return ip
			}
		}
	}
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	return host
}
