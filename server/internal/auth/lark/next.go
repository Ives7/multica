package lark

import "regexp"

// SAME_ORIGIN_PATH_REGEX matches a same-origin relative path:
//   - must start with `/`
//   - allowed chars are letters, digits, and the URL-safe punctuation
//     subset that may appear in a real route+query (`_-/.?&=%`)
// Anything else (full URL, scheme-less double-slash, javascript: …)
// is rejected outright before the controller ever sees it.
var sameOriginPathRegex = regexp.MustCompile(`^/[A-Za-z0-9_\-/.?&=%]*$`)

const maxNextLen = 512

// SanitizeNext validates a `next` param coming from a query string. Returns
// the path unchanged if it's safe, empty string otherwise. The OAuth
// authorize handler stores the result in Redis so it survives the
// round-trip; we re-run SanitizeNext on consume too because (a) the
// store could in theory be corrupted across versions, and (b) defense
// in depth is cheap.
//
// Rejection rules (mirrors g0 sanitizeNext):
//  1. empty / longer than 512 chars
//  2. doesn't match SAME_ORIGIN_PATH_REGEX
//  3. second character is `/` or `\` — protects against `//evil.com` and
//     `/\evil.com`, both of which browsers treat as protocol-relative
//     and would happily redirect off-origin
func SanitizeNext(raw string) string {
	if raw == "" || len(raw) > maxNextLen {
		return ""
	}
	if !sameOriginPathRegex.MatchString(raw) {
		return ""
	}
	if len(raw) >= 2 && (raw[1] == '/' || raw[1] == '\\') {
		return ""
	}
	return raw
}
