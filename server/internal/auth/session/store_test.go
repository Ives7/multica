package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func freshStore(t *testing.T) (*Store, *redis.Client, *miniredis.Miniredis) {
	t.Helper()
	srv := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	t.Cleanup(func() { rdb.Close() })
	store := NewStore(rdb)
	return store, rdb, srv
}

func TestStore_CreateGetDelete(t *testing.T) {
	store, _, _ := freshStore(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)
	payload := Payload{
		UserID:     "user-1",
		CreatedAt:  now,
		LastSeenAt: now,
		IP:         "10.0.0.1",
		UserAgent:  "Mozilla/5.0",
		Label:      "Chrome on macOS",
	}

	sid, err := store.Create(ctx, payload)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !SIDRegex.MatchString(sid) {
		t.Fatalf("returned sid %q does not match SIDRegex", sid)
	}

	got, err := store.Get(ctx, sid)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.UserID != payload.UserID || got.IP != payload.IP || got.Label != payload.Label {
		t.Fatalf("Get returned mismatched payload: %+v", got)
	}

	if err := store.Delete(ctx, sid); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get(ctx, sid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete: expected ErrNotFound, got %v", err)
	}
}

func TestStore_Get_InvalidSID(t *testing.T) {
	store, _, _ := freshStore(t)
	if _, err := store.Get(context.Background(), "not-a-sid"); !errors.Is(err, ErrInvalidSID) {
		t.Fatalf("expected ErrInvalidSID, got %v", err)
	}
}

func TestStore_DeleteAllForUser(t *testing.T) {
	store, _, _ := freshStore(t)
	ctx := context.Background()

	uid := "user-many"
	var sids []string
	for i := 0; i < 3; i++ {
		sid, err := store.Create(ctx, Payload{UserID: uid})
		if err != nil {
			t.Fatalf("Create #%d: %v", i, err)
		}
		sids = append(sids, sid)
	}

	deleted, err := store.DeleteAllForUser(ctx, uid, nil)
	if err != nil {
		t.Fatalf("DeleteAllForUser: %v", err)
	}
	if deleted != 3 {
		t.Fatalf("deleted = %d, want 3", deleted)
	}

	for _, sid := range sids {
		if _, err := store.Get(ctx, sid); !errors.Is(err, ErrNotFound) {
			t.Errorf("session %q still present after DeleteAllForUser", sid[:8])
		}
	}
}

func TestStore_DeleteAllForUser_PreservesExcept(t *testing.T) {
	store, _, _ := freshStore(t)
	ctx := context.Background()

	uid := "user-keep-current"
	keepSID, _ := store.Create(ctx, Payload{UserID: uid})
	otherSID, _ := store.Create(ctx, Payload{UserID: uid})

	deleted, err := store.DeleteAllForUser(ctx, uid, &keepSID)
	if err != nil {
		t.Fatalf("DeleteAllForUser: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("deleted = %d, want 1 (other only)", deleted)
	}

	if _, err := store.Get(ctx, keepSID); err != nil {
		t.Errorf("kept session was wiped: %v", err)
	}
	if _, err := store.Get(ctx, otherSID); !errors.Is(err, ErrNotFound) {
		t.Errorf("other session not wiped: %v", err)
	}
}

func TestStore_ListByUser(t *testing.T) {
	store, _, _ := freshStore(t)
	ctx := context.Background()

	uid := "user-list"
	currSID, _ := store.Create(ctx, Payload{UserID: uid, Label: "current"})
	_, _ = store.Create(ctx, Payload{UserID: uid, Label: "other"})

	list, err := store.ListByUser(ctx, uid, currSID)
	if err != nil {
		t.Fatalf("ListByUser: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(list))
	}
	var foundCurrent bool
	for _, s := range list {
		if len(s.SIDPrefix) != 8 {
			t.Errorf("sid_prefix len = %d, want 8 (got %q)", len(s.SIDPrefix), s.SIDPrefix)
		}
		if s.IsCurrent {
			foundCurrent = true
		}
	}
	if !foundCurrent {
		t.Errorf("expected one row to be IsCurrent=true")
	}
}

func TestStore_DeleteByPrefix(t *testing.T) {
	store, _, _ := freshStore(t)
	ctx := context.Background()

	uid := "user-prefix"
	sid, _ := store.Create(ctx, Payload{UserID: uid})

	// Short prefixes are refused.
	if _, err := store.DeleteByPrefix(ctx, uid, "abc"); !errors.Is(err, ErrInvalidSID) {
		t.Fatalf("short prefix: expected ErrInvalidSID, got %v", err)
	}

	prefix := sid[:8]
	deleted, err := store.DeleteByPrefix(ctx, uid, prefix)
	if err != nil {
		t.Fatalf("DeleteByPrefix: %v", err)
	}
	if !deleted {
		t.Fatal("DeleteByPrefix returned deleted=false")
	}

	if _, err := store.Get(ctx, sid); !errors.Is(err, ErrNotFound) {
		t.Errorf("session not deleted")
	}
}
