package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/auth/session"
	"github.com/redis/go-redis/v9"
)

// authTestRedis spins up an in-process Redis substitute and returns a
// connected client. Used by every Auth-middleware test that needs a real
// session.Store — miniredis is part of the suite so unit tests run with
// no external services.
func authTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	srv := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	t.Cleanup(func() { rdb.Close() })
	return rdb
}

func newSessionStore(t *testing.T) (*session.Store, *redis.Client) {
	rdb := authTestRedis(t)
	return session.NewStore(rdb), rdb
}

func TestAuth_NoCredentials(t *testing.T) {
	mw := Auth(nil, nil, nil)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	}))

	req := httptest.NewRequest("GET", "/api/me", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
	if got := w.Body.String(); got != `{"error":"missing authorization"}` {
		t.Fatalf("unexpected body: %s", got)
	}
}

func TestAuth_AuthorizationWithoutBearerPrefix(t *testing.T) {
	mw := Auth(nil, nil, nil)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	}))

	req := httptest.NewRequest("GET", "/api/me", nil)
	req.Header.Set("Authorization", "Token mul_xyz")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
	if got := w.Body.String(); got != `{"error":"invalid authorization format"}` {
		t.Fatalf("unexpected body: %s", got)
	}
}

func TestAuth_BearerNonPATRejected(t *testing.T) {
	// JWTs are no longer accepted. Anything that isn't a mul_ PAT in the
	// Authorization header must 401 — daemon tokens (mdt_) belong on
	// /api/daemon only.
	cases := []string{
		"some.jwt.token",
		"mdt_some_daemon_token",
		"random",
	}
	for _, tok := range cases {
		t.Run(tok, func(t *testing.T) {
			mw := Auth(nil, nil, nil)
			handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Fatal("next handler should not be called")
			}))

			req := httptest.NewRequest("GET", "/api/me", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)

			if w.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d", w.Code)
			}
		})
	}
}

func TestAuth_PATCacheHit(t *testing.T) {
	rdb := authTestRedis(t)
	cache := auth.NewPATCache(rdb)
	if cache == nil {
		t.Fatal("expected non-nil cache")
	}

	const rawToken = "mul_cache_hit_test_token"
	hash := auth.HashToken(rawToken)
	cache.Set(context.Background(), hash, "cached-user-id", auth.AuthCacheTTL)

	var gotUserID string
	mw := Auth(nil, cache, nil) // nil queries — only safe on cache hit
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserID = r.Header.Get("X-User-ID")
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/api/me", nil)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on cache hit, got %d", w.Code)
	}
	if gotUserID != "cached-user-id" {
		t.Fatalf("expected cached X-User-ID, got %q", gotUserID)
	}
}

func TestAuth_PATCacheMissNilQueries(t *testing.T) {
	// On cache miss the middleware would normally hit the DB; with a nil
	// queries handle it must surface 401 rather than panic.
	rdb := authTestRedis(t)
	cache := auth.NewPATCache(rdb)

	mw := Auth(nil, cache, nil)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	}))

	req := httptest.NewRequest("GET", "/api/me", nil)
	req.Header.Set("Authorization", "Bearer mul_unknown_token")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestAuth_SessionCookie_InvalidFormat(t *testing.T) {
	store, _ := newSessionStore(t)
	mw := Auth(nil, nil, store)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	}))

	req := httptest.NewRequest("GET", "/api/me", nil)
	req.AddCookie(&http.Cookie{Name: auth.AuthCookieName, Value: "not-a-valid-sid"})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 invalid sid, got %d", w.Code)
	}
	// Server must clear the bad cookie so the browser stops retrying.
	clearFound := false
	for _, c := range w.Result().Cookies() {
		if c.Name == auth.AuthCookieName && c.MaxAge < 0 {
			clearFound = true
		}
	}
	if !clearFound {
		t.Fatalf("expected auth cookie to be cleared on invalid sid")
	}
}

func TestAuth_SessionCookie_NotFound(t *testing.T) {
	store, _ := newSessionStore(t)
	mw := Auth(nil, nil, store)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	}))

	// Well-formed sid that has never been Created — Redis returns Nil.
	sid, err := session.GenerateSID()
	if err != nil {
		t.Fatalf("GenerateSID: %v", err)
	}
	req := httptest.NewRequest("GET", "/api/me", nil)
	req.AddCookie(&http.Cookie{Name: auth.AuthCookieName, Value: sid})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d (body=%s)", w.Code, w.Body.String())
	}
}

func TestAuth_SessionCookie_Valid(t *testing.T) {
	store, _ := newSessionStore(t)
	sid, err := store.Create(context.Background(), session.Payload{
		UserID:    "valid-user-id",
		IP:        "203.0.113.5",
		UserAgent: "Mozilla/5.0 Chrome/120.0",
	})
	if err != nil {
		t.Fatalf("session.Create: %v", err)
	}

	var gotUserID string
	var gotSID string
	mw := Auth(nil, nil, store)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserID = r.Header.Get("X-User-ID")
		gotSID = SIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/api/me", nil)
	req.AddCookie(&http.Cookie{Name: auth.AuthCookieName, Value: sid})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	if gotUserID != "valid-user-id" {
		t.Fatalf("expected X-User-ID=valid-user-id, got %q", gotUserID)
	}
	if gotSID != sid {
		t.Fatalf("expected SIDFromContext=%q, got %q", sid, gotSID)
	}
}

func TestAuth_SessionCookie_NilStore503(t *testing.T) {
	// Defensive: if the store wasn't wired up we must surface 503 rather
	// than panic on a nil-pointer deref. Hits the well-formed-sid path
	// (well-formed sids skip the format-rejection branch and reach the
	// store).
	mw := Auth(nil, nil, nil)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	}))

	sid, err := session.GenerateSID()
	if err != nil {
		t.Fatalf("GenerateSID: %v", err)
	}
	req := httptest.NewRequest("GET", "/api/me", nil)
	req.AddCookie(&http.Cookie{Name: auth.AuthCookieName, Value: sid})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", w.Code)
	}
}

func TestAuth_SessionCookie_CSRFRequiredOnPOST(t *testing.T) {
	store, _ := newSessionStore(t)
	sid, err := store.Create(context.Background(), session.Payload{UserID: "u1"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	mw := Auth(nil, nil, store)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called on missing CSRF")
	}))

	req := httptest.NewRequest("POST", "/api/agents", nil)
	req.AddCookie(&http.Cookie{Name: auth.AuthCookieName, Value: sid})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF, got %d (body=%s)", w.Code, w.Body.String())
	}
}
