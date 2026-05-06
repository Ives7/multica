// Package session implements server-side opaque session IDs (sids) backed
// by Redis. Sessions replace the prior 30-day HS256 JWT cookie: the cookie
// now carries an opaque 32-byte token, the payload lives at session:<sid>
// in Redis, and revocation works by deleting the key — giving us
// "kick everyone / change permission immediately" semantics that JWT
// could not.
package session

import (
	"crypto/rand"
	"encoding/base64"
	"regexp"
)

// SIDRegex matches the wire format of a sid: base64url-encoded 32 random
// bytes, no padding. The auth middleware uses this to reject obviously
// malformed cookies before touching Redis — keeps a hostile / corrupted
// cookie from racking up GET roundtrips. Length is exact (43) because
// 32 bytes base64url encodes to ceil(32 * 4 / 3) = 43 chars without
// padding.
var SIDRegex = regexp.MustCompile(`^[A-Za-z0-9_\-]{43}$`)

// GenerateSID returns a new random sid in the wire format documented on
// SIDRegex. 32 bytes of entropy is overkill for collision avoidance but
// gives enough margin that a single brute-force lookup on Redis is
// computationally infeasible (192 effective bits — guessing requires more
// requests than the per-process Redis throughput will sustain in a
// human-detection window).
func GenerateSID() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}
