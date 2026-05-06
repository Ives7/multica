package lark

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/redis/go-redis/v9"
)

const (
	stateKeyPrefix = "lark:oauth:state:"
	// 5 minutes is a generous bound — Lark redirects from passport.feishu.cn
	// usually take <1s, this leaves room for the user closing the popup
	// and reopening, browser DNS hangs, etc. Longer than this and the
	// pool of live states grows enough to matter for memory; shorter
	// and slow networks fail legit users.
	stateTTLSeconds = 300
)

// StateOpts is the structured payload carried through the OAuth round-trip.
// next: the original path the user wanted to land on (already sanitized).
// platform: "desktop" / "" — desktop gets routed to /auth/handoff instead
//
//	of `next` to mint a PAT for the native app.
//
// cliCallback: localhost URL the multica CLI is listening on for the
//
//	nonce hand-off. When set, callback redirects there with the nonce
//	(NOT the PAT) appended so the CLI can call /api/handoff/redeem.
//
// cliState: opaque token the CLI generated to detect cross-window leaks;
//
//	we round-trip it back unchanged.
type StateOpts struct {
	Next        string `json:"next,omitempty"`
	Platform    string `json:"platform,omitempty"`
	CLICallback string `json:"cliCallback,omitempty"`
	CLIState    string `json:"cliState,omitempty"`
}

// StateService stores OAuth state in Redis. The browser also gets the
// state in a short-lived cookie so the callback can do dual verification
// — a Redis hit alone could be replayed by an attacker who recovered the
// state from the URL; the cookie binds the verification to "the same
// browser that initiated the authorize".
type StateService struct {
	rdb *redis.Client
}

func NewStateService(rdb *redis.Client) *StateService {
	return &StateService{rdb: rdb}
}

func stateKey(s string) string { return stateKeyPrefix + s }

// Issue stores opts and returns a fresh state token. 24 random bytes give
// 192 bits of entropy — collision-free for the lifetime of any
// reasonable application, and brute-forcing one of millions of live
// states inside the 5-minute window is computationally infeasible.
func (s *StateService) Issue(ctx context.Context, opts StateOpts) (string, error) {
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	state := base64.RawURLEncoding.EncodeToString(buf[:])

	body, err := json.Marshal(opts)
	if err != nil {
		return "", err
	}
	if err := s.rdb.Set(ctx, stateKey(state), body, stateTTLSeconds*1e9).Err(); err != nil {
		return "", err
	}
	return state, nil
}

// Consume runs GET+DEL atomically (GETDEL command). Returns ErrInvalidState
// if the key is missing — either because TTL expired, because the state
// was already used (replay), or because someone is hitting the callback
// with an invented value. The Lua-style atomicity is critical: a naive
// GET-then-DEL can be raced by two concurrent callbacks both seeing
// "valid" and both completing the login.
func (s *StateService) Consume(ctx context.Context, state string) (StateOpts, error) {
	if state == "" {
		return StateOpts{}, ErrInvalidState
	}
	raw, err := s.rdb.GetDel(ctx, stateKey(state)).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return StateOpts{}, ErrInvalidState
		}
		return StateOpts{}, err
	}
	var opts StateOpts
	if err := json.Unmarshal(raw, &opts); err != nil {
		return StateOpts{}, ErrInvalidState
	}
	// Re-sanitize on consume — see comment in SanitizeNext docstring.
	opts.Next = SanitizeNext(opts.Next)
	return opts, nil
}
