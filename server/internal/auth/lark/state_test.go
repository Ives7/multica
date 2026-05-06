package lark

import (
	"context"
	"errors"
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/alicebob/miniredis/v2"
)

// mini spins up an in-process Redis substitute. miniredis ships in
// most Go test setups; if it's missing, `go mod tidy` is the fix —
// it's a pure test dependency.
func mini(t *testing.T) (*redis.Client, *miniredis.Miniredis) {
	t.Helper()
	srv := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	t.Cleanup(func() { rdb.Close() })
	return rdb, srv
}

func TestStateService_IssueConsume(t *testing.T) {
	rdb, _ := mini(t)
	svc := NewStateService(rdb)
	ctx := context.Background()

	want := StateOpts{Next: "/dashboard", Platform: "desktop"}
	state, err := svc.Issue(ctx, want)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if state == "" {
		t.Fatal("Issue returned empty state")
	}

	got, err := svc.Consume(ctx, state)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if got.Next != want.Next || got.Platform != want.Platform {
		t.Fatalf("Consume returned %+v, want %+v", got, want)
	}
}

func TestStateService_ConsumeReplay(t *testing.T) {
	rdb, _ := mini(t)
	svc := NewStateService(rdb)
	ctx := context.Background()

	state, err := svc.Issue(ctx, StateOpts{})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := svc.Consume(ctx, state); err != nil {
		t.Fatalf("first Consume: %v", err)
	}
	// Second consume must reject — GETDEL drained the entry.
	if _, err := svc.Consume(ctx, state); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("second Consume: expected ErrInvalidState, got %v", err)
	}
}

func TestStateService_ConsumeUnknown(t *testing.T) {
	rdb, _ := mini(t)
	svc := NewStateService(rdb)
	if _, err := svc.Consume(context.Background(), "nope"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Consume(unknown): expected ErrInvalidState, got %v", err)
	}
}

func TestStateService_NextSanitizedOnConsume(t *testing.T) {
	rdb, srv := mini(t)
	svc := NewStateService(rdb)
	ctx := context.Background()

	// Tamper with the stored value to inject a non-relative next; consume
	// should silently drop it.
	state, _ := svc.Issue(ctx, StateOpts{Next: "/ok"})
	srv.Set("lark:oauth:state:"+state, `{"next":"//evil.com"}`)

	got, err := svc.Consume(ctx, state)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if got.Next != "" {
		t.Fatalf("expected sanitized empty next, got %q", got.Next)
	}
}
