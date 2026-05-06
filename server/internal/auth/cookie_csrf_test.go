package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCSRF_BoundToSID verifies that the HMAC binds to the sid in the
// auth cookie, not just to the CSRF_SECRET. Two requests with different
// sids must produce CSRF tokens that don't validate against each
// other's auth cookie.
func TestCSRF_BoundToSID(t *testing.T) {
	t.Setenv("CSRF_SECRET", "test-secret-must-be-at-least-32-bytes-long-please")
	t.Setenv("FRONTEND_ORIGIN", "http://localhost:3000")

	resetCSRFOnce()

	const sidA = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdef"
	const sidB = "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210_-ZzZzZz"

	// Set cookies for sid A and capture the CSRF cookie value.
	recA := httptest.NewRecorder()
	if err := SetAuthCookies(recA, sidA, time.Hour); err != nil {
		t.Fatalf("SetAuthCookies A: %v", err)
	}
	csrfA := readCookie(t, recA.Result().Cookies(), CSRFCookieName)
	if csrfA == "" {
		t.Fatal("missing CSRF cookie A")
	}

	// Same secret, different sid — CSRF cookie B from A's secret won't
	// validate when the auth cookie carries B (sid mismatch).
	req := httptest.NewRequest(http.MethodPost, "/api/anything", nil)
	req.AddCookie(&http.Cookie{Name: AuthCookieName, Value: sidB})
	req.Header.Set("X-CSRF-Token", csrfA)
	if ValidateCSRF(req) {
		t.Fatal("CSRF validated across different sids — HMAC binding broken")
	}

	// And the matching sid does validate.
	req2 := httptest.NewRequest(http.MethodPost, "/api/anything", nil)
	req2.AddCookie(&http.Cookie{Name: AuthCookieName, Value: sidA})
	req2.Header.Set("X-CSRF-Token", csrfA)
	if !ValidateCSRF(req2) {
		t.Fatal("CSRF should validate for the originating sid")
	}
}

// TestCSRF_DifferentSecretsRejectEachOther verifies that the secret
// itself is part of the trust boundary — two servers with different
// CSRF_SECRETs cannot accept each other's tokens.
func TestCSRF_DifferentSecretsRejectEachOther(t *testing.T) {
	t.Setenv("CSRF_SECRET", "secret-A--------------------------------")
	t.Setenv("FRONTEND_ORIGIN", "http://localhost:3000")
	resetCSRFOnce()

	const sid = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdef"
	rec := httptest.NewRecorder()
	if err := SetAuthCookies(rec, sid, time.Hour); err != nil {
		t.Fatalf("SetAuthCookies: %v", err)
	}
	csrf := readCookie(t, rec.Result().Cookies(), CSRFCookieName)

	// Switch the secret and revalidate — must fail.
	t.Setenv("CSRF_SECRET", "secret-B--------------------------------")
	resetCSRFOnce()

	req := httptest.NewRequest(http.MethodPost, "/api/x", nil)
	req.AddCookie(&http.Cookie{Name: AuthCookieName, Value: sid})
	req.Header.Set("X-CSRF-Token", csrf)
	if ValidateCSRF(req) {
		t.Fatal("CSRF validated under a rotated secret — secret not part of HMAC")
	}
}

// TestValidateCSRF_SafeMethodsBypass mirrors the existing semantics:
// GET/HEAD/OPTIONS skip the check entirely.
func TestValidateCSRF_SafeMethodsBypass(t *testing.T) {
	t.Setenv("CSRF_SECRET", "any-secret-that-is-32-or-more-bytes-long----")
	resetCSRFOnce()

	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		req := httptest.NewRequest(m, "/api/x", nil)
		// No cookies, no header — still passes.
		if !ValidateCSRF(req) {
			t.Errorf("safe method %s should bypass CSRF", m)
		}
	}
}

func readCookie(t *testing.T, cookies []*http.Cookie, name string) string {
	t.Helper()
	for _, c := range cookies {
		if c.Name == name {
			return c.Value
		}
	}
	for _, c := range cookies {
		t.Logf("cookie: %s=%q", c.Name, c.Value)
	}
	if !strings.Contains(name, "auth") {
		t.Fatalf("cookie %q not found", name)
	}
	return ""
}

// resetCSRFOnce is a test-only escape hatch — production code uses
// sync.Once to load CSRF_SECRET exactly once. Tests need to swap the
// secret across cases, so we expose a way to clear the once.
func resetCSRFOnce() {
	csrfSecretOnce = sync.Once{}
	csrfSecretBytes = nil
}
