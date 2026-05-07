package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/multica-ai/multica/server/internal/analytics"
	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/events"
	"github.com/multica-ai/multica/server/internal/realtime"
)

// Shared integration-test infrastructure. Tests in this package depend on:
//   - testPool         — Postgres pool, gated on DATABASE_URL connectivity
//   - testRedisClient  — miniredis-backed redis.Client (always available)
//   - testServer       — httptest.Server fronted by NewRouter
//   - testToken        — long-lived PAT (mul_<...>) for the integration user
//   - authRequest()    — Bearer-PAT helper used by the HTTP integration tests
//
// Tests that need a real Postgres skip cleanly when DATABASE_URL is unset
// or unreachable — `go test ./...` works on a stock laptop without the DB
// (the integration cases just don't execute). Redis is always provided by
// miniredis so PAT-cache + session-store dependent paths don't have to
// guard against nil.

var (
	testPool         *pgxpool.Pool
	testRedis        *miniredis.Miniredis
	testRedisClient  *redis.Client
	testServer       *httptest.Server
	testToken        string
	testTokenHashRow string
	testUserID       string
	testWorkspaceID  string
)

const (
	integrationTestEmail         = "integration-test@multica.ai"
	integrationTestName          = "Integration Tester"
	integrationTestWorkspaceSlug = "integration-tests"
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = "postgres://multica:multica@localhost:5432/multica?sslmode=disable"
	}

	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		fmt.Printf("Skipping integration tests: could not connect to database: %v\n", err)
		os.Exit(0)
	}
	if err := pool.Ping(ctx); err != nil {
		fmt.Printf("Skipping integration tests: database not reachable: %v\n", err)
		pool.Close()
		os.Exit(0)
	}

	testPool = pool

	testRedis, err = miniredis.Run()
	if err != nil {
		fmt.Printf("Failed to start miniredis: %v\n", err)
		pool.Close()
		os.Exit(1)
	}
	testRedisClient = redis.NewClient(&redis.Options{Addr: testRedis.Addr()})

	testUserID, testWorkspaceID, err = setupIntegrationTestFixture(ctx, pool)
	if err != nil {
		fmt.Printf("Failed to set up integration test fixture: %v\n", err)
		pool.Close()
		os.Exit(1)
	}

	testToken, testTokenHashRow, err = mintIntegrationPAT(ctx, pool, testUserID)
	if err != nil {
		fmt.Printf("Failed to mint integration PAT: %v\n", err)
		_ = cleanupIntegrationTestFixture(ctx, pool)
		pool.Close()
		os.Exit(1)
	}

	hub := realtime.NewHub()
	go hub.Run()

	bus := events.New()
	registerListeners(bus, hub)
	router := NewRouter(pool, hub, bus, analytics.NoopClient{}, testRedisClient)
	testServer = httptest.NewServer(router)

	code := m.Run()

	testServer.Close()
	if testTokenHashRow != "" {
		_, _ = pool.Exec(context.Background(), `DELETE FROM personal_access_token WHERE token_hash = $1`, testTokenHashRow)
	}
	if err := cleanupIntegrationTestFixture(context.Background(), pool); err != nil {
		fmt.Printf("Failed to clean up integration test fixture: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	testRedisClient.Close()
	testRedis.Close()
	pool.Close()
	os.Exit(code)
}

func setupIntegrationTestFixture(ctx context.Context, pool *pgxpool.Pool) (string, string, error) {
	if err := cleanupIntegrationTestFixture(ctx, pool); err != nil {
		return "", "", err
	}

	var userID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO "user" (name, email)
		VALUES ($1, $2)
		RETURNING id
	`, integrationTestName, integrationTestEmail).Scan(&userID); err != nil {
		return "", "", err
	}

	var workspaceID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO workspace (name, slug, description)
		VALUES ($1, $2, $3)
		RETURNING id
	`, "Integration Tests", integrationTestWorkspaceSlug, "Temporary workspace for router integration tests").Scan(&workspaceID); err != nil {
		return "", "", err
	}

	if _, err := pool.Exec(ctx, `
		INSERT INTO member (workspace_id, user_id, role)
		VALUES ($1, $2, 'owner')
	`, workspaceID, userID); err != nil {
		return "", "", err
	}

	var runtimeID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO agent_runtime (
			workspace_id, daemon_id, name, runtime_mode, provider, status, device_info, metadata, last_seen_at
		)
		VALUES ($1, NULL, $2, 'cloud', $3, 'online', $4, '{}'::jsonb, now())
		RETURNING id
	`, workspaceID, "Integration Test Runtime", "integration_test_runtime", "Integration test runtime").Scan(&runtimeID); err != nil {
		return "", "", err
	}

	if _, err := pool.Exec(ctx, `
		INSERT INTO agent (
			workspace_id, name, description, runtime_mode, runtime_config,
			runtime_id, visibility, max_concurrent_tasks, owner_id
		)
		VALUES ($1, $2, '', 'cloud', '{}'::jsonb, $3, 'workspace', 1, $4)
	`, workspaceID, "Integration Test Agent", runtimeID, userID); err != nil {
		return "", "", err
	}

	return userID, workspaceID, nil
}

func cleanupIntegrationTestFixture(ctx context.Context, pool *pgxpool.Pool) error {
	if _, err := pool.Exec(ctx, `DELETE FROM workspace WHERE slug = $1`, integrationTestWorkspaceSlug); err != nil {
		return err
	}
	if _, err := pool.Exec(ctx, `DELETE FROM "user" WHERE email = $1`, integrationTestEmail); err != nil {
		return err
	}
	return nil
}

// mintIntegrationPAT generates a fresh PAT, persists its hash, and returns
// the raw token + stored hash. The hash is also returned so TestMain can
// drop the row at the end.
func mintIntegrationPAT(ctx context.Context, pool *pgxpool.Pool, userID string) (string, string, error) {
	raw, err := auth.GeneratePATToken()
	if err != nil {
		return "", "", err
	}
	hash := auth.HashToken(raw)

	if _, err := pool.Exec(ctx, `
		INSERT INTO personal_access_token (user_id, name, token_hash, token_prefix, expires_at, device_kind)
		VALUES ($1, $2, $3, $4, NULL, NULL)
	`, userID, "integration-test-pat", hash, raw[:8]); err != nil {
		return "", "", err
	}
	return raw, hash, nil
}

// authRequest issues an authenticated HTTP request using the integration
// user's PAT (mul_<...> Bearer). X-Workspace-ID is set to the integration
// workspace so handlers that resolve workspace from the header succeed.
func authRequest(t *testing.T, method, path string, body any) *http.Response {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, testServer.URL+path, bodyReader)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("X-Workspace-ID", testWorkspaceID)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	return resp
}

// readJSON consumes the response body and decodes it into v, failing the
// test on malformed JSON.
func readJSON(t *testing.T, resp *http.Response, v any) {
	t.Helper()
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
}
