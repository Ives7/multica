package handler

import (
	"net/http"
	"os"
)

// AppConfig is the shape returned by GET /api/config. Auth-related
// fields shrunk to a single LoginURL — the web app uses it as the
// destination for "Sign in" buttons and as the URL the auth-bootstrap
// helper assigns to window.location on 401. Self-hosted operators no
// longer need to wire Google client IDs or signup flags; the only
// auth knob left is the Lark app config (server-side env, not exposed).
type AppConfig struct {
	CdnDomain string `json:"cdn_domain"`
	LoginURL  string `json:"login_url"`

	// PostHog public config for the frontend. The key is the same Project
	// API Key the backend uses; returning it here (instead of baking it
	// into the frontend bundle via NEXT_PUBLIC_*) means self-hosted
	// instances — whose server returns an empty key — automatically
	// disable frontend event shipping too.
	PosthogKey  string `json:"posthog_key"`
	PosthogHost string `json:"posthog_host"`
}

// GetConfig is mounted on the public (unauthenticated) route group because
// the web app calls it before login to render any branding-relevant
// fields. Only safe-for-anonymous data here.
func (h *Handler) GetConfig(w http.ResponseWriter, r *http.Request) {
	config := AppConfig{
		LoginURL: "/api/auth/lark/authorize",
	}
	if h.Storage != nil {
		config.CdnDomain = h.Storage.CdnDomain()
	}

	if v := os.Getenv("ANALYTICS_DISABLED"); v != "true" && v != "1" {
		config.PosthogKey = os.Getenv("POSTHOG_API_KEY")
		config.PosthogHost = os.Getenv("POSTHOG_HOST")
		if config.PosthogHost == "" && config.PosthogKey != "" {
			config.PosthogHost = "https://us.i.posthog.com"
		}
	}

	writeJSON(w, http.StatusOK, config)
}
