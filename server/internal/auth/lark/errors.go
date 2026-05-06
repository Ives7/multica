// Package lark implements Lark/Feishu OAuth: building the authorize URL,
// issuing+consuming the anti-CSRF state, exchanging code → token,
// resolving user_info, and upserting the multica user. The output is
// always a session sid; the lark access/refresh tokens are intentionally
// discarded after user_info because multica does not call any Lark
// business APIs after login.
package lark

import "errors"

// ErrInvalidState — state cookie did not match query, or the state has
// already been consumed (replay attempt). Maps to /auth/error?code=INVALID_STATE.
var ErrInvalidState = errors.New("oauth state invalid or replayed")

// ErrLarkTokenExchange — code → token exchange returned non-2xx or empty
// body. Covers both "code already used" and configuration mismatches
// (wrong redirect_uri, wrong client_id). Maps to LARK_TOKEN_EXCHANGE_FAILED.
var ErrLarkTokenExchange = errors.New("lark token exchange failed")

// ErrLarkUpstreamTimeout — Lark endpoint did not respond inside our 5s
// budget, or returned a 5xx. Distinguished from ErrLarkTokenExchange so
// the user sees "服务暂不可达" rather than "登录失败" — the latter
// implies the user did something wrong, the former clearly says
// "retry later". Maps to LARK_UPSTREAM_TIMEOUT (504).
var ErrLarkUpstreamTimeout = errors.New("lark upstream timeout")

// ErrTenantNotAllowed — the resolved tenant_key is not in
// ALLOWED_TENANT_KEYS, OR the allowlist is empty (fail-close — empty
// list rejects everyone, NOT "everyone allowed"). Maps to TENANT_NOT_ALLOWED (403).
var ErrTenantNotAllowed = errors.New("tenant not in allowlist")
