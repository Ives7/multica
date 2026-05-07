package lark

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client speaks the two Lark OpenAPI endpoints we need: oidc/access_token
// (code -> access_token) and authen/v1/user_info (access_token -> {union_id,
// open_id, tenant_key, name, avatar_url, email}). We deliberately do NOT
// pull in @larksuiteoapi/lark-sdk for these — the SDK is large, drags in
// a full HTTP retry stack, and we only need 2 endpoints. Hand-rolling
// keeps the binary small and makes timeout handling explicit.
type Client struct {
	appID        string
	appSecret    string
	domain       string
	redirectURI  string
	scopes       string
	httpClient   *http.Client
	tenantAccess func(ctx context.Context) (string, error)
}

// NewClient reads config from env. Missing required env vars are
// validated separately at startup (bootstrap_check) — by the time this
// is called we assume LARK_APP_ID etc are non-empty.
func NewClient(appID, appSecret, redirectURI, domain, scopes string) *Client {
	if domain == "" {
		domain = "https://open.feishu.cn"
	}
	if scopes == "" {
		scopes = "offline_access contact:user.email:readonly"
	}
	c := &Client{
		appID:       appID,
		appSecret:   appSecret,
		domain:      domain,
		redirectURI: redirectURI,
		scopes:      scopes,
		httpClient:  &http.Client{Timeout: 5 * time.Second},
	}
	c.tenantAccess = c.fetchTenantAccessToken
	return c
}

// BuildAuthorizeURL returns the URL the user should be 302'd to. We swap
// the open. host for passport. — open.feishu.cn serves the API surface,
// passport.feishu.cn serves the login UI, and the docs say the
// authorize endpoint lives on passport.
func (c *Client) BuildAuthorizeURL(state string) string {
	host := strings.Replace(c.domain, "//open.", "//passport.", 1)
	q := url.Values{
		"client_id":     {c.appID},
		"redirect_uri":  {c.redirectURI},
		"response_type": {"code"},
		"state":         {state},
		"scope":         {c.scopes},
	}
	return host + "/suite/passport/oauth/authorize?" + q.Encode()
}

// TokenResponse is the minimal projection we need from the access_token
// endpoint. We don't store the refresh_token (multica doesn't call Lark
// business APIs after sign-in, so renewing isn't useful).
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

// UserInfo mirrors authen/v1/user_info's `data` payload.
type UserInfo struct {
	UnionID         string `json:"union_id"`
	OpenID          string `json:"open_id"`
	TenantKey       string `json:"tenant_key"`
	Name            string `json:"name"`
	Nickname        string `json:"nickname"`
	DisplayName     string `json:"display_name"`
	EnName          string `json:"en_name"`
	AvatarURL       string `json:"avatar_url"`
	Email           string `json:"email"`
	EnterpriseEmail string `json:"enterprise_email"`
}

type larkEnvelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

type tenantAccessResponse struct {
	Code              int    `json:"code"`
	Msg               string `json:"msg"`
	TenantAccessToken string `json:"tenant_access_token"`
	Expire            int    `json:"expire"`
}

// ExchangeCode trades the OAuth code for an access_token. The endpoint
// expects an Authorization: Bearer <tenant_access_token> header — that
// token is itself fetched via app_id/app_secret. We do that fetch on
// every call rather than caching: tenant_access_token has a 2-hour TTL,
// caching adds complexity and rate-limit-handling failure modes for
// negligible gain (login is not on a hot path).
func (c *Client) ExchangeCode(ctx context.Context, code string) (TokenResponse, error) {
	tat, err := c.tenantAccess(ctx)
	if err != nil {
		return TokenResponse{}, err
	}

	body, err := json.Marshal(map[string]string{
		"grant_type": "authorization_code",
		"code":       code,
	})
	if err != nil {
		return TokenResponse{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.domain+"/open-apis/authen/v1/oidc/access_token",
		strings.NewReader(string(body)))
	if err != nil {
		return TokenResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tat)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return TokenResponse{}, classifyNetErr(err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return TokenResponse{}, ErrLarkUpstreamTimeout
	}
	if resp.StatusCode >= 500 {
		return TokenResponse{}, ErrLarkUpstreamTimeout
	}

	var env larkEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return TokenResponse{}, fmt.Errorf("%w: parse envelope: %v", ErrLarkTokenExchange, err)
	}
	if env.Code != 0 {
		return TokenResponse{}, fmt.Errorf("%w: code=%d msg=%s", ErrLarkTokenExchange, env.Code, env.Msg)
	}
	var tr TokenResponse
	if err := json.Unmarshal(env.Data, &tr); err != nil {
		return TokenResponse{}, fmt.Errorf("%w: parse data: %v", ErrLarkTokenExchange, err)
	}
	if tr.AccessToken == "" {
		return TokenResponse{}, ErrLarkTokenExchange
	}
	return tr, nil
}

// FetchUserInfo calls authen/v1/user_info with the user's own
// access_token (Bearer). This returns the union_id we use as the stable
// identity key.
func (c *Client) FetchUserInfo(ctx context.Context, userAccessToken string) (UserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.domain+"/open-apis/authen/v1/user_info", nil)
	if err != nil {
		return UserInfo{}, err
	}
	req.Header.Set("Authorization", "Bearer "+userAccessToken)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return UserInfo{}, classifyNetErr(err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return UserInfo{}, ErrLarkUpstreamTimeout
	}
	if resp.StatusCode >= 500 {
		return UserInfo{}, ErrLarkUpstreamTimeout
	}

	var env larkEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return UserInfo{}, fmt.Errorf("%w: parse envelope: %v", ErrLarkTokenExchange, err)
	}
	if env.Code != 0 {
		return UserInfo{}, fmt.Errorf("%w: code=%d msg=%s", ErrLarkTokenExchange, env.Code, env.Msg)
	}
	var info UserInfo
	if err := json.Unmarshal(env.Data, &info); err != nil {
		return UserInfo{}, fmt.Errorf("%w: parse data: %v", ErrLarkTokenExchange, err)
	}
	if info.UnionID == "" {
		// No union_id means this account isn't visible to our
		// application — surface as a generic exchange failure rather
		// than a tenant rejection (which is a different code path).
		return UserInfo{}, ErrLarkTokenExchange
	}
	return info, nil
}

func (c *Client) fetchTenantAccessToken(ctx context.Context) (string, error) {
	body, err := json.Marshal(map[string]string{
		"app_id":     c.appID,
		"app_secret": c.appSecret,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.domain+"/open-apis/auth/v3/tenant_access_token/internal",
		strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", classifyNetErr(err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", ErrLarkUpstreamTimeout
	}
	if resp.StatusCode >= 500 {
		return "", ErrLarkUpstreamTimeout
	}

	var t tenantAccessResponse
	if err := json.Unmarshal(raw, &t); err != nil {
		return "", fmt.Errorf("%w: tenant_access parse: %v", ErrLarkTokenExchange, err)
	}
	if t.Code != 0 || t.TenantAccessToken == "" {
		return "", fmt.Errorf("%w: tenant_access code=%d msg=%s", ErrLarkTokenExchange, t.Code, t.Msg)
	}
	return t.TenantAccessToken, nil
}

// classifyNetErr collapses transport-layer errors into our two upstream
// error categories. context deadline / net.Error.Timeout are reported as
// upstream timeout (504) so the user gets "retry" UX rather than
// "your code is wrong" UX.
func classifyNetErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrLarkUpstreamTimeout
	}
	type timeoutAware interface{ Timeout() bool }
	var ta timeoutAware
	if errors.As(err, &ta) && ta.Timeout() {
		return ErrLarkUpstreamTimeout
	}
	return fmt.Errorf("%w: %v", ErrLarkTokenExchange, err)
}
