package middleware

import (
	"context"
	"os"
	"testing"

	"github.com/redis/go-redis/v9"
)

// newRedisTestClient connects to REDIS_TEST_URL, flushes, and skips
// when the env var is unset — same gating pattern the rest of the
// suite uses for Redis-backed tests, so `go test ./...` works on a
// stock laptop without a Redis. Lives in its own file because the
// JWT-era auth_test.go is build-tagged out and we still need this
// helper for daemon_auth_test.go.
func newRedisTestClient(t *testing.T) *redis.Client {
	t.Helper()
	url := os.Getenv("REDIS_TEST_URL")
	if url == "" {
		t.Skip("REDIS_TEST_URL not set")
	}
	opts, err := redis.ParseURL(url)
	if err != nil {
		t.Fatalf("parse REDIS_TEST_URL: %v", err)
	}
	rdb := redis.NewClient(opts)
	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Skipf("REDIS_TEST_URL unreachable: %v", err)
	}
	if err := rdb.FlushDB(ctx).Err(); err != nil {
		t.Fatalf("flushdb: %v", err)
	}
	t.Cleanup(func() {
		rdb.FlushDB(context.Background())
		rdb.Close()
	})
	return rdb
}
