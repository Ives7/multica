package handler

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// mockDB satisfies db.DBTX so handler tests can inject a synthetic
// failure into any query call. The originating test (daemon_test.go)
// uses it specifically for GetAgentTask transient-error coverage; the
// `getUserErr` field name predates the daemon migration and is kept
// as-is to avoid touching unrelated tests, but the value is returned
// for ANY Query/QueryRow/Exec — that's intentional, so a test can
// assert "any DB hiccup must surface as 500, not 404".
type mockDB struct {
	getUserErr error
}

func (m *mockDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if m.getUserErr != nil {
		return pgconn.CommandTag{}, m.getUserErr
	}
	return pgconn.CommandTag{}, nil
}

func (m *mockDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if m.getUserErr != nil {
		return nil, m.getUserErr
	}
	return nil, nil
}

func (m *mockDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return mockRow{err: m.getUserErr}
}

type mockRow struct {
	err error
}

func (r mockRow) Scan(...any) error { return r.err }
