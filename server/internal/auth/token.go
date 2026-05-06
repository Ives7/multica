package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// GeneratePATToken creates a new personal access token: "mul_" + 40 random hex chars.
// PATs are the only long-lived user credential after the JWT removal — issued
// either manually via /settings/tokens or via the handoff nonce protocol for
// CLI/desktop devices.
func GeneratePATToken() (string, error) {
	b := make([]byte, 20) // 20 bytes = 40 hex chars
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate PAT token: %w", err)
	}
	return "mul_" + hex.EncodeToString(b), nil
}

// GenerateDaemonToken creates a new daemon auth token: "mdt_" + 40 random hex chars.
// Daemon tokens are independent from sessions and PATs — a daemon registers
// once and uses its mdt_ token for the lifetime of its installation.
func GenerateDaemonToken() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate daemon token: %w", err)
	}
	return "mdt_" + hex.EncodeToString(b), nil
}

// HashToken returns the hex-encoded SHA-256 hash of a token string.
// Used at lookup time so the raw token never lives in the DB.
func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}
