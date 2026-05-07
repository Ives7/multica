package lark

import (
	"context"
	"os"
	"strings"

	"github.com/jackc/pgx/v5/pgtype"
	db "github.com/multica-ai/multica/server/pkg/db/generated"
)

// userQueries is the narrow surface of *db.Queries that ExecuteCallback
// needs. Defined here so unit tests can pass a fake without dragging in
// a full *pgxpool.Pool.
type userQueries interface {
	UpsertUserByUnionID(ctx context.Context, arg db.UpsertUserByUnionIDParams) (db.User, error)
}

// Pipeline orchestrates the OAuth callback steps:
//  1. tenant allowlist must be non-empty (fail-close — empty list rejects everyone)
//  2. exchange code → access_token
//  3. user_info via access_token → {union_id, ...}
//  4. tenant_key must appear in allowlist
//  5. UpsertUserByUnionID
//  6. discard tokens (no persistence)
//
// The session creation happens OUTSIDE Pipeline (in the controller),
// because Pipeline doesn't own Redis/cookies — it owns the Lark side.
type Pipeline struct {
	client  *Client
	queries userQueries
}

func NewPipeline(client *Client, q userQueries) *Pipeline {
	return &Pipeline{client: client, queries: q}
}

// CallbackResult is what the controller receives back. The user object
// is the persisted db.User row — the controller uses .ID for the session
// payload; nothing about Lark survives past this struct.
type CallbackResult struct {
	User db.User
}

// ExecuteCallback runs steps 1–6. The five-step sequence is documented
// in the change spec; preserving the order matters because (a) checking
// the allowlist before any HTTP roundtrip means a misconfigured server
// fails fast, and (b) double-checking the tenant after fetching user_info
// catches the case where allowlist was loaded with an empty value at
// startup but is non-empty in env now (we re-read every call so config
// changes don't require a restart).
func (p *Pipeline) ExecuteCallback(ctx context.Context, code string) (CallbackResult, error) {
	allowed := allowedTenantKeys()
	if len(allowed) == 0 {
		return CallbackResult{}, ErrTenantNotAllowed
	}

	tokens, err := p.client.ExchangeCode(ctx, code)
	if err != nil {
		return CallbackResult{}, err
	}
	info, err := p.client.FetchUserInfo(ctx, tokens.AccessToken)
	if err != nil {
		return CallbackResult{}, err
	}
	if !contains(allowed, info.TenantKey) {
		return CallbackResult{}, ErrTenantNotAllowed
	}

	user, err := p.queries.UpsertUserByUnionID(ctx, db.UpsertUserByUnionIDParams{
		Name:      defaultName(info),
		Email:     textOrNull(defaultEmail(info)),
		AvatarUrl: textOrNull(info.AvatarURL),
		UnionID:   pgtype.Text{String: info.UnionID, Valid: true},
		OpenID:    textOrNull(info.OpenID),
		TenantKey: pgtype.Text{String: info.TenantKey, Valid: true},
	})
	if err != nil {
		return CallbackResult{}, err
	}
	// tokens.AccessToken / tokens.RefreshToken go out of scope here —
	// nothing else holds a reference, GC will reclaim them.
	return CallbackResult{User: user}, nil
}

// allowedTenantKeys parses ALLOWED_TENANT_KEYS into a slice. Empty / all-
// whitespace returns an empty slice — the caller MUST treat that as
// "reject everyone" (fail-close).
func allowedTenantKeys() []string {
	raw := strings.TrimSpace(os.Getenv("ALLOWED_TENANT_KEYS"))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func contains(haystack []string, needle string) bool {
	for _, v := range haystack {
		if v == needle {
			return true
		}
	}
	return false
}

func defaultName(info UserInfo) string {
	for _, name := range []string{info.Name, info.Nickname, info.DisplayName, info.EnName} {
		if strings.TrimSpace(name) != "" {
			return strings.TrimSpace(name)
		}
	}
	email := defaultEmail(info)
	if email != "" {
		if at := strings.Index(email, "@"); at > 0 {
			return email[:at]
		}
		return email
	}
	return "Unnamed user"
}

func defaultEmail(info UserInfo) string {
	email := strings.TrimSpace(info.Email)
	if email != "" {
		return email
	}
	return strings.TrimSpace(info.EnterpriseEmail)
}

func textOrNull(v string) pgtype.Text {
	if v == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: v, Valid: true}
}
