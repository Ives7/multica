package handler

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/auth/lark"
	"github.com/multica-ai/multica/server/internal/auth/session"
	"github.com/multica-ai/multica/server/internal/middleware"
)

// LarkAuthorize handles GET /api/auth/lark/authorize.
//
// Inputs (all optional):
//
//	next         — same-origin path to redirect to after successful login
//	platform     — "desktop" forces /auth/handoff routing post-callback
//	cli_callback — localhost URL the multica CLI is listening on
//	cli_state    — opaque token the CLI generated to bind callback to launch
//
// Output: 302 to passport.feishu.cn, having stored a fresh state both in
// Redis (lark:oauth:state:<state>) and in the multica_oauth_state cookie.
// Both must match on callback.
func (h *Handler) LarkAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	opts := lark.StateOpts{
		Next:        lark.SanitizeNext(q.Get("next")),
		Platform:    sanitizePlatform(q.Get("platform")),
		CLICallback: sanitizeCLICallback(q.Get("cli_callback")),
		CLIState:    truncate(q.Get("cli_state"), 256),
	}

	state, err := h.LarkState.Issue(r.Context(), opts)
	if err != nil {
		slog.Error("lark authorize: state issue failed", "error", err)
		writeError(w, http.StatusServiceUnavailable, "auth temporarily unavailable")
		return
	}
	auth.SetOAuthStateCookie(w, state)

	// Stop intermediaries from caching the redirect — the next user on
	// the same shared browser must re-issue state.
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, h.LarkClient.BuildAuthorizeURL(state), http.StatusFound)
}

// LarkCallback handles GET /api/auth/lark/callback. The handler is
// public (no Auth middleware) but state-cookie-bound — the cookie was
// set in LarkAuthorize and must round-trip with the redirect.
func (h *Handler) LarkCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	q := r.URL.Query()
	queryState := q.Get("state")
	queryCode := q.Get("code")

	cookieState := ""
	if c, err := r.Cookie(auth.OAuthStateCookieName); err == nil {
		cookieState = c.Value
	}
	if queryState == "" || cookieState == "" || queryState != cookieState {
		redirectToFrontend(w, r, "/auth/error?code=INVALID_STATE")
		return
	}

	opts, err := h.LarkState.Consume(r.Context(), queryState)
	if err != nil {
		redirectToFrontend(w, r, "/auth/error?code=INVALID_STATE")
		return
	}

	if queryCode == "" {
		redirectToFrontend(w, r, "/auth/error?code=LARK_TOKEN_EXCHANGE_FAILED")
		return
	}

	res, err := h.LarkPipeline.ExecuteCallback(r.Context(), queryCode)
	if err != nil {
		switch {
		case errors.Is(err, lark.ErrTenantNotAllowed):
			redirectToFrontend(w, r, "/auth/error?code=TENANT_NOT_ALLOWED")
		case errors.Is(err, lark.ErrLarkUpstreamTimeout):
			slog.Warn("lark callback: upstream timeout", "error", err)
			redirectToFrontend(w, r, "/auth/error?code=LARK_UPSTREAM_TIMEOUT")
		case errors.Is(err, lark.ErrLarkTokenExchange):
			slog.Warn("lark callback: token exchange failed", "error", err)
			redirectToFrontend(w, r, "/auth/error?code=LARK_TOKEN_EXCHANGE_FAILED")
		default:
			slog.Error("lark callback: unexpected error", "error", err)
			redirectToFrontend(w, r, "/auth/error?code=LARK_TOKEN_EXCHANGE_FAILED")
		}
		return
	}

	now := time.Now()
	ua := r.UserAgent()
	payload := session.Payload{
		UserID:     uuidToString(res.User.ID),
		CreatedAt:  now,
		LastSeenAt: now,
		IP:         middleware.ClientIPForRequest(r),
		UserAgent:  ua,
		Label:      session.DeriveLabel(ua),
	}
	sid, err := h.SessionStore.Create(r.Context(), payload)
	if err != nil {
		slog.Error("lark callback: session create failed", "error", err)
		redirectToFrontend(w, r, "/auth/error?code=SESSION_PERSIST_FAILED")
		return
	}
	if err := auth.SetAuthCookies(w, sid, h.SessionStore.TTL()); err != nil {
		slog.Error("lark callback: set cookies failed", "error", err)
		redirectToFrontend(w, r, "/auth/error?code=SESSION_PERSIST_FAILED")
		return
	}

	// Routing decision: desktop / CLI flows are intercepted to /auth/handoff
	// regardless of `next`. Otherwise honor the sanitized next, defaulting
	// to "/" for plain browser logins.
	if opts.Platform == "desktop" || opts.CLICallback != "" {
		dst := buildHandoffURL(opts)
		redirectToFrontend(w, r, dst)
		return
	}

	dst := opts.Next
	if dst == "" {
		dst = "/"
	}
	redirectToFrontend(w, r, dst)
}

func redirectToFrontend(w http.ResponseWriter, r *http.Request, path string) {
	http.Redirect(w, r, frontendRedirectURL(path), http.StatusFound)
}

func frontendRedirectURL(path string) string {
	if path == "" || path[0] != '/' {
		path = "/"
	}
	origin := strings.TrimRight(strings.TrimSpace(os.Getenv("FRONTEND_ORIGIN")), "/")
	if origin == "" {
		origin = "http://localhost:3000"
	}
	return origin + path
}

// buildHandoffURL constructs /auth/handoff?... preserving platform /
// cli_callback / cli_state. We intentionally re-encode rather than
// pass-through to avoid header injection if any state was tampered with
// despite the GETDEL replay protection.
func buildHandoffURL(opts lark.StateOpts) string {
	q := url.Values{}
	if opts.Platform != "" {
		q.Set("platform", opts.Platform)
	}
	if opts.CLICallback != "" {
		q.Set("cli_callback", opts.CLICallback)
	}
	if opts.CLIState != "" {
		q.Set("cli_state", opts.CLIState)
	}
	encoded := q.Encode()
	if encoded == "" {
		return "/auth/handoff"
	}
	return "/auth/handoff?" + encoded
}

func sanitizePlatform(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "desktop":
		return "desktop"
	case "cli":
		return "cli"
	}
	return ""
}

// sanitizeCLICallback enforces the same constraints as the frontend
// validateCliCallback: only http://, hostname must be loopback or RFC1918
// private, port in [1, 65535]. Returns empty string on rejection.
func sanitizeCLICallback(raw string) string {
	if raw == "" || len(raw) > 256 {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if u.Scheme != "http" {
		return ""
	}
	host := u.Hostname()
	if host == "" {
		return ""
	}
	if !isLoopbackOrPrivate(host) {
		return ""
	}
	if u.Port() == "" {
		return ""
	}
	return raw
}

func isLoopbackOrPrivate(host string) bool {
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if strings.HasPrefix(host, "10.") {
		return true
	}
	if strings.HasPrefix(host, "192.168.") {
		return true
	}
	if strings.HasPrefix(host, "172.") {
		// 172.16.0.0 – 172.31.255.255
		parts := strings.Split(host, ".")
		if len(parts) == 4 {
			second := parts[1]
			if len(second) > 0 && len(second) < 3 {
				if n, err := atoi(second); err == nil && n >= 16 && n <= 31 {
					return true
				}
			}
		}
	}
	return false
}

func atoi(s string) (int, error) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errInvalidInt
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}

var errInvalidInt = errors.New("not an integer")

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
