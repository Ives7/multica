package lark

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	db "github.com/multica-ai/multica/server/pkg/db/generated"
)

type fakeQueries struct {
	gotParams db.UpsertUserByUnionIDParams
	user      db.User
	err       error
}

func (f *fakeQueries) UpsertUserByUnionID(_ context.Context, p db.UpsertUserByUnionIDParams) (db.User, error) {
	f.gotParams = p
	return f.user, f.err
}

// Constructs a Client whose token-exchange and user_info paths are
// short-circuited via the tenantAccess hook plus an HTTP transport
// stub. We only test the orchestration here — the HTTP-level error
// mapping is covered separately when integration tests with the real
// Lark client land in Phase 7.
type stubClient struct {
	tokenErr      error
	infoErr       error
	info          UserInfo
	gotCode       string
	gotAccess     string
	exchangeCalls int
}

func (s *stubClient) ExchangeCode(ctx context.Context, code string) (TokenResponse, error) {
	s.exchangeCalls++
	s.gotCode = code
	if s.tokenErr != nil {
		return TokenResponse{}, s.tokenErr
	}
	return TokenResponse{AccessToken: "AT-" + code, ExpiresIn: 3600}, nil
}

func (s *stubClient) FetchUserInfo(ctx context.Context, accessToken string) (UserInfo, error) {
	s.gotAccess = accessToken
	if s.infoErr != nil {
		return UserInfo{}, s.infoErr
	}
	return s.info, nil
}

// pipelineWithStub wires a Pipeline to a stubClient via a tiny adapter
// that mirrors the methods Pipeline calls.
type pipelineClient interface {
	ExchangeCode(ctx context.Context, code string) (TokenResponse, error)
	FetchUserInfo(ctx context.Context, accessToken string) (UserInfo, error)
}

// We can't easily inject a stubClient into Pipeline because Pipeline
// takes the concrete *Client. Validate the orchestration by testing
// allowedTenantKeys() and the contains() helper directly here, plus
// wire up the unhappy-path mapping via direct calls into Pipeline.
//
// (The full HTTP exchange path is covered by client_test.go, which
// uses a httptest server.)

func TestAllowedTenantKeys(t *testing.T) {
	cases := []struct {
		name string
		env  string
		want []string
	}{
		{"empty rejects all", "", nil},
		{"whitespace only", "   ", nil},
		{"single", "tenant_a", []string{"tenant_a"}},
		{"multi with spaces", " tenant_a , tenant_b , ", []string{"tenant_a", "tenant_b"}},
		{"trims empty entries", ",,tenant_a,,", []string{"tenant_a"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ALLOWED_TENANT_KEYS", tc.env)
			got := allowedTenantKeys()
			if len(got) != len(tc.want) {
				t.Fatalf("allowedTenantKeys() = %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("allowedTenantKeys() = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

func TestContains(t *testing.T) {
	if !contains([]string{"a", "b", "c"}, "b") {
		t.Fatal("contains: should match middle")
	}
	if contains([]string{"a", "b"}, "z") {
		t.Fatal("contains: false positive")
	}
	if contains(nil, "x") {
		t.Fatal("contains: nil should not match")
	}
}

func TestDefaultName(t *testing.T) {
	cases := []struct {
		name string
		in   UserInfo
		want string
	}{
		{"name preferred", UserInfo{Name: "Alice", Email: "a@b.c"}, "Alice"},
		{"nickname fallback", UserInfo{Nickname: "Ali", Email: "a@b.c"}, "Ali"},
		{"display name fallback", UserInfo{DisplayName: "Alice D", Email: "a@b.c"}, "Alice D"},
		{"english name fallback", UserInfo{EnName: "Alice E", Email: "a@b.c"}, "Alice E"},
		{"trimmed empty falls back", UserInfo{Name: "   ", Email: "alice@example.com"}, "alice"},
		{"enterprise email fallback", UserInfo{EnterpriseEmail: "alice@corp.example"}, "alice"},
		{"no email no name", UserInfo{}, "Unnamed user"},
		{"email without @", UserInfo{Email: "weird"}, "weird"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := defaultName(tc.in); got != tc.want {
				t.Fatalf("defaultName(%+v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestDefaultEmail(t *testing.T) {
	cases := []struct {
		name string
		in   UserInfo
		want string
	}{
		{"email preferred", UserInfo{Email: " user@example.com ", EnterpriseEmail: "corp@example.com"}, "user@example.com"},
		{"enterprise fallback", UserInfo{EnterpriseEmail: " corp@example.com "}, "corp@example.com"},
		{"empty", UserInfo{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := defaultEmail(tc.in); got != tc.want {
				t.Fatalf("defaultEmail(%+v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestTextOrNull(t *testing.T) {
	if v := textOrNull(""); v.Valid {
		t.Fatal("textOrNull(\"\") should be invalid")
	}
	if v := textOrNull("x"); !v.Valid || v.String != "x" {
		t.Fatalf("textOrNull(\"x\") = %+v", v)
	}
}

// TestPipeline_ExecuteCallback_TenantClosed exercises step (1) — the
// fail-close behavior that protects against an unconfigured deployment
// from authenticating any tenant.
func TestPipeline_ExecuteCallback_TenantClosed(t *testing.T) {
	t.Setenv("ALLOWED_TENANT_KEYS", "")

	q := &fakeQueries{user: db.User{ID: pgtype.UUID{Bytes: [16]byte{1}, Valid: true}}}
	p := NewPipeline(nil, q) // client unused on this path

	_, err := p.ExecuteCallback(context.Background(), "any-code")
	if !errors.Is(err, ErrTenantNotAllowed) {
		t.Fatalf("expected ErrTenantNotAllowed, got %v", err)
	}
}
