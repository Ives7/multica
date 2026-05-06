package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

// bootstrapCheck validates required config and infrastructure
// connectivity before the HTTP server starts listening. Any failure
// returns an error that main should treat as fatal — multica's auth
// model has no graceful degradation, so booting with broken auth is
// worse than failing to boot.
//
// Required env vars (all must be non-empty):
//   - LARK_APP_ID, LARK_APP_SECRET, LARK_REDIRECT_URI: needed to build
//     the authorize URL and exchange codes; missing = no logins ever.
//   - ALLOWED_TENANT_KEYS: fail-close. Empty list rejects everyone, so
//     missing here means production users will be blocked. Better to
//     fail at boot than to fail every callback.
//   - CSRF_SECRET (>=32 bytes): HMAC key for csrf cookie signing.
//   - REDIS_URL: session store + handoff store + state store all
//     require Redis.
//
// Connectivity checks (db + redis ping) are short-budget (5s) so a
// transient outage at boot does not silently block the server forever.
func bootstrapCheck(ctx context.Context, pool *pgxpool.Pool, rdb *redis.Client) error {
	required := map[string]string{
		"LARK_APP_ID":         os.Getenv("LARK_APP_ID"),
		"LARK_APP_SECRET":     os.Getenv("LARK_APP_SECRET"),
		"LARK_REDIRECT_URI":   os.Getenv("LARK_REDIRECT_URI"),
		"ALLOWED_TENANT_KEYS": os.Getenv("ALLOWED_TENANT_KEYS"),
		"CSRF_SECRET":         os.Getenv("CSRF_SECRET"),
		"REDIS_URL":           os.Getenv("REDIS_URL"),
	}
	var missing []string
	for k, v := range required {
		if strings.TrimSpace(v) == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("required env vars are empty: %s — refusing to start", strings.Join(missing, ", "))
	}

	if len(os.Getenv("CSRF_SECRET")) < 32 {
		return errors.New("CSRF_SECRET must be at least 32 bytes; generate with `openssl rand -hex 32`")
	}

	if rdb == nil {
		return errors.New("Redis client is nil despite REDIS_URL being set; check REDIS_URL syntax")
	}

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if err := rdb.Ping(pingCtx).Err(); err != nil {
		return fmt.Errorf("redis ping failed: %w", err)
	}
	if err := pool.Ping(pingCtx); err != nil {
		return fmt.Errorf("db ping failed: %w", err)
	}
	return nil
}
