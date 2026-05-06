package session

import "time"

// Payload is the value stored at session:<sid>.
//
// Intentionally minimal: just enough to identify the user, render the
// /settings/sessions UI, and let DeleteAllForUser fan out via the reverse
// index. We do NOT store the Lark access/refresh token — multica does not
// call Lark business APIs after sign-in, so storing them only adds token
// renewal complexity for no benefit. The Lark token is consumed once
// inside ExecuteCallback to fetch the union_id and discarded.
//
// Label is the human-readable summary shown in /settings/sessions
// ("Chrome on macOS", "Safari on iPhone", ...). It is derived from the
// User-Agent at session creation time and stored, not re-derived on
// every read — UA strings can change mid-session (browser update, IP
// change behind a forward proxy that rewrites UA) and we want a stable
// label for the user's own audit view.
type Payload struct {
	UserID     string    `json:"userId"`
	CreatedAt  time.Time `json:"createdAt"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"userAgent"`
	Label      string    `json:"label"`
}

// SessionInfo is the projection returned by ListByUser — used by
// GET /api/me/sessions. SIDPrefix is the first 8 chars of the sid; the
// full sid is never returned to the client (the cookie itself is the
// only place a full sid surfaces, and that is HttpOnly). IsCurrent is
// derived by comparing the prefix against the request's own sid in the
// handler, not stored.
type SessionInfo struct {
	SIDPrefix  string    `json:"sid_prefix"`
	Label      string    `json:"label"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	IsCurrent  bool      `json:"is_current"`
}

// DeriveLabel turns a User-Agent into the short label shown in the
// sessions UI. Order matters — we test "Edge" before "Chrome" because
// Edge advertises both. Unknown agents fall back to the first up-to-32
// chars of the UA so the user still has something to recognize the
// session by; truncating prevents a malicious UA from turning the table
// into a wall of text.
func DeriveLabel(userAgent string) string {
	browser := pickBrowser(userAgent)
	os := pickOS(userAgent)
	if browser == "" && os == "" {
		if len(userAgent) > 32 {
			return userAgent[:32] + "…"
		}
		if userAgent == "" {
			return "Unknown device"
		}
		return userAgent
	}
	if browser == "" {
		return os
	}
	if os == "" {
		return browser
	}
	return browser + " on " + os
}

func pickBrowser(ua string) string {
	switch {
	case containsFold(ua, "Edg/"):
		return "Edge"
	case containsFold(ua, "OPR/") || containsFold(ua, "Opera"):
		return "Opera"
	case containsFold(ua, "Firefox/"):
		return "Firefox"
	case containsFold(ua, "Chrome/"):
		return "Chrome"
	case containsFold(ua, "Safari/"):
		return "Safari"
	case containsFold(ua, "multica-cli"):
		return "Multica CLI"
	case containsFold(ua, "multica-desktop"):
		return "Multica Desktop"
	}
	return ""
}

func pickOS(ua string) string {
	// iOS check goes BEFORE macOS — Safari on iOS reports both
	// "iPhone" and "Mac OS X" in its UA ("CPU iPhone OS 17_0 like
	// Mac OS X"), so a naive "Mac OS first" check would mislabel
	// every iPhone visit.
	switch {
	case containsFold(ua, "iPhone") || containsFold(ua, "iPad") || containsFold(ua, "iOS"):
		return "iOS"
	case containsFold(ua, "Android"):
		return "Android"
	case containsFold(ua, "Windows"):
		return "Windows"
	case containsFold(ua, "Mac OS") || containsFold(ua, "Macintosh") || containsFold(ua, "(darwin)"):
		return "macOS"
	case containsFold(ua, "Linux"):
		return "Linux"
	}
	return ""
}

func containsFold(haystack, needle string) bool {
	if len(needle) > len(haystack) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if equalFold(haystack[i:i+len(needle)], needle) {
			return true
		}
	}
	return false
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
