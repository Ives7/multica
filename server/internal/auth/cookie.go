package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	AuthCookieName       = "multica_auth"
	CSRFCookieName       = "multica_csrf"
	OAuthStateCookieName = "multica_oauth_state"
	// session cookie max-age is left to the caller of SetAuthCookies —
	// we want it to mirror SESSION_TTL_SECONDS in Redis, but the auth
	// package has no Redis dependency, so the controller passes maxAge
	// in.
)

var (
	ipCookieDomainWarnOnce sync.Once
	csrfSecretOnce         sync.Once
	csrfSecretBytes        []byte
)

// cookieDomain returns the trimmed COOKIE_DOMAIN env value, or "" if it looks
// like an IP address. RFC 6265 §4.1.2.3 forbids IP literals in the cookie
// Domain attribute, so browsers silently drop Set-Cookie headers that carry
// one. An IP value here is almost always a misconfiguration.
func cookieDomain() string {
	raw := strings.TrimSpace(os.Getenv("COOKIE_DOMAIN"))
	if raw == "" {
		return ""
	}
	if ip := net.ParseIP(strings.TrimPrefix(raw, ".")); ip != nil {
		ipCookieDomainWarnOnce.Do(func() {
			slog.Warn(
				"COOKIE_DOMAIN looks like an IP address; ignoring. RFC 6265 forbids IP literals in the cookie Domain attribute, so browsers would drop the Set-Cookie. Leave COOKIE_DOMAIN empty for single-host deployments, or use a real domain.",
				"value", raw,
			)
		})
		return ""
	}
	return raw
}

// isSecureCookie reports whether session cookies should carry the Secure flag.
// Derived from the scheme of FRONTEND_ORIGIN — browsers silently drop Secure
// cookies received on a plain-HTTP page, so the flag has to track the actual
// user-facing scheme rather than a coarser environment name.
func isSecureCookie() bool {
	raw := strings.TrimSpace(os.Getenv("FRONTEND_ORIGIN"))
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "https")
}

// csrfSecret returns the bytes of CSRF_SECRET. Lazy-loaded once because
// bootstrap_check has already validated it's >=32 bytes at startup.
// Using a separate secret (instead of the sid itself) means that even if
// the CSRF cookie leaks, an attacker cannot reverse-engineer the sid;
// HMAC's one-way property protects against that direction.
func csrfSecret() []byte {
	csrfSecretOnce.Do(func() {
		raw := strings.TrimSpace(os.Getenv("CSRF_SECRET"))
		csrfSecretBytes = []byte(raw)
	})
	return csrfSecretBytes
}

// generateCSRFToken creates a CSRF token bound to the sid via HMAC over
// the CSRF_SECRET key.
//
// Format: hex(nonce) + "." + hex(HMAC-SHA256(CSRF_SECRET, nonce || sid))
//
// Why HMAC over CSRF_SECRET (not the sid)? An attacker who can write a
// cookie on a sibling subdomain (when COOKIE_DOMAIN is set) can plant a
// fake auth + csrf cookie pair. Binding the HMAC to a server-side secret
// the attacker can never see ensures forging a valid (auth, csrf) pair
// requires knowing both the sid AND the secret.
func generateCSRFToken(sid string) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	nonceHex := hex.EncodeToString(nonce)

	mac := hmac.New(sha256.New, csrfSecret())
	mac.Write(nonce)
	mac.Write([]byte(sid))
	sig := hex.EncodeToString(mac.Sum(nil))

	return nonceHex + "." + sig, nil
}

// SetAuthCookies installs the multica_auth (HttpOnly opaque sid) and
// multica_csrf (readable HMAC) cookies. maxAge mirrors the Redis
// session TTL — the controller calls this from the Lark callback after
// session.Create and passes session.Store.TTL().
func SetAuthCookies(w http.ResponseWriter, sid string, maxAge time.Duration) error {
	secure := isSecureCookie()
	domain := cookieDomain()
	expires := time.Now().Add(maxAge)
	maxAgeSeconds := int(maxAge / time.Second)

	http.SetCookie(w, &http.Cookie{
		Name:     AuthCookieName,
		Value:    sid,
		Path:     "/",
		Domain:   domain,
		MaxAge:   maxAgeSeconds,
		Expires:  expires,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode, // Lax so the OAuth callback redirect carries the cookie.
	})

	csrfToken, err := generateCSRFToken(sid)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    csrfToken,
		Path:     "/",
		Domain:   domain,
		MaxAge:   maxAgeSeconds,
		Expires:  expires,
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	return nil
}

// SetOAuthStateCookie sets the short-lived multica_oauth_state cookie.
// The state value is also persisted in Redis; the cookie binds the
// callback verification to the same browser that initiated the flow.
// Path scoped to /api/auth/lark so the cookie isn't sent on every
// request — it has no business outside the OAuth round-trip.
func SetOAuthStateCookie(w http.ResponseWriter, state string) {
	http.SetCookie(w, &http.Cookie{
		Name:     OAuthStateCookieName,
		Value:    state,
		Path:     "/api/auth/lark",
		MaxAge:   300,
		HttpOnly: true,
		Secure:   isSecureCookie(),
		// Lax instead of Strict — passport.feishu.cn issues a 302 back
		// to /api/auth/lark/callback, which is a top-level navigation
		// from a different origin. Strict drops the cookie on that
		// navigation; Lax preserves it.
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearAuthCookies removes the auth and CSRF cookies. The OAuth state
// cookie is short-lived enough that we don't bother explicitly clearing
// it.
func ClearAuthCookies(w http.ResponseWriter) {
	domain := cookieDomain()
	secure := isSecureCookie()

	http.SetCookie(w, &http.Cookie{
		Name:     AuthCookieName,
		Value:    "",
		Path:     "/",
		Domain:   domain,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    "",
		Path:     "/",
		Domain:   domain,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ValidateCSRF checks the X-CSRF-Token header against the sid in the
// auth cookie. The CSRF token is HMAC(CSRF_SECRET, nonce || sid), so we
// recompute the HMAC and constant-time compare. Returns true for safe
// methods (no CSRF needed).
func ValidateCSRF(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}

	csrfHeader := r.Header.Get("X-CSRF-Token")
	if csrfHeader == "" {
		return false
	}

	authCookie, err := r.Cookie(AuthCookieName)
	if err != nil || authCookie.Value == "" {
		return false
	}

	parts := strings.SplitN(csrfHeader, ".", 2)
	if len(parts) != 2 {
		return false
	}

	nonce, err := hex.DecodeString(parts[0])
	if err != nil {
		return false
	}

	expectedSig, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}

	mac := hmac.New(sha256.New, csrfSecret())
	mac.Write(nonce)
	mac.Write([]byte(authCookie.Value))
	return hmac.Equal(mac.Sum(nil), expectedSig)
}
