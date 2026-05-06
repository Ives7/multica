package session

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	defaultTTL       = 7 * 24 * time.Hour
	sessionKeyPrefix = "session:"
	userIndexPrefix  = "user-sessions:"
	// touchQueueSize bounds how many in-flight Touch operations we'll
	// queue before dropping. Sliding TTL is best-effort: missing one
	// refresh just means the session expires up to (TTL/refresh-window)
	// earlier than it could. Far better to drop a Touch than to
	// back-pressure the auth middleware.
	touchQueueSize  = 1024
	touchWorkerPool = 4
)

// Store wraps Redis for session lifecycle operations. It maintains a
// reverse index user-sessions:<userID> as a SET of sids so that
// DeleteAllForUser (called on permission change / member removal) can
// fan out without scanning all session keys.
//
// A nil *Store is intentionally NOT supported. The session store is on
// the critical path of every authenticated request — failing fast at
// startup if Redis is unreachable (see bootstrap_check) is preferable
// to silent no-op fallback.
type Store struct {
	rdb *redis.Client
	ttl time.Duration

	touchCh   chan touchJob
	touchOnce sync.Once
	touchWG   sync.WaitGroup
}

type touchJob struct {
	sid       string
	ip        string
	userAgent string
	now       time.Time
}

// NewStore returns a Store using rdb. ttl is read from
// SESSION_TTL_SECONDS (default 7 days). The async Touch workers start
// lazily on first Touch — that way unit tests that never call Touch
// don't have to spawn goroutines.
func NewStore(rdb *redis.Client) *Store {
	ttl := defaultTTL
	if raw := os.Getenv("SESSION_TTL_SECONDS"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			ttl = time.Duration(parsed) * time.Second
		} else {
			slog.Warn("SESSION_TTL_SECONDS invalid; using default", "value", raw, "default", ttl.String())
		}
	}
	return &Store{
		rdb:     rdb,
		ttl:     ttl,
		touchCh: make(chan touchJob, touchQueueSize),
	}
}

// TTL exposes the configured session TTL so cookie max-age can mirror it.
func (s *Store) TTL() time.Duration { return s.ttl }

func sessionKey(sid string) string { return sessionKeyPrefix + sid }
func userIndex(userID string) string { return userIndexPrefix + userID }

// Create persists the payload and returns the new sid. Both the
// session:<sid> JSON write and the user-sessions:<uid> SADD are issued
// in a single MULTI/EXEC pipeline so a partial failure can't leave the
// reverse index pointing at a missing session (or vice versa).
func (s *Store) Create(ctx context.Context, p Payload) (string, error) {
	sid, err := GenerateSID()
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(p)
	if err != nil {
		return "", err
	}

	pipe := s.rdb.TxPipeline()
	pipe.Set(ctx, sessionKey(sid), body, s.ttl)
	pipe.SAdd(ctx, userIndex(p.UserID), sid)
	// Reverse index lives at least as long as the longest session in it;
	// re-EXPIRE on every Create so a user with a steady stream of
	// sessions keeps the SET alive without us tracking individual
	// expiries. Idempotent: the value just gets bumped.
	pipe.Expire(ctx, userIndex(p.UserID), s.ttl)
	if _, err := pipe.Exec(ctx); err != nil {
		return "", wrapRedisErr(err)
	}
	return sid, nil
}

// Get returns the payload at session:<sid>. Returns ErrNotFound when
// the key is missing or has TTL'd out, ErrInvalidSID when sid is
// malformed, ErrStoreUnavailable on infra errors.
func (s *Store) Get(ctx context.Context, sid string) (Payload, error) {
	if !SIDRegex.MatchString(sid) {
		return Payload{}, ErrInvalidSID
	}
	raw, err := s.rdb.Get(ctx, sessionKey(sid)).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return Payload{}, ErrNotFound
		}
		return Payload{}, wrapRedisErr(err)
	}
	var p Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		// Stored value is corrupt — treat as not-found and let the
		// caller clear the cookie. Don't return ErrStoreUnavailable,
		// which would 503 and pin the user out.
		slog.Warn("session store: corrupt payload", "sid_prefix", sid[:8], "error", err)
		return Payload{}, ErrNotFound
	}
	return p, nil
}

// Touch refreshes the session's TTL and updates lastSeenAt/ip/ua. It is
// asynchronous: the job is enqueued and processed by a worker pool, so
// the auth middleware never blocks on Redis. Failures are logged and
// dropped — the worst case is a session expiring up to TTL early.
func (s *Store) Touch(sid, ip, userAgent string) {
	if !SIDRegex.MatchString(sid) {
		return
	}
	s.touchOnce.Do(s.startTouchWorkers)
	job := touchJob{sid: sid, ip: ip, userAgent: userAgent, now: time.Now()}
	select {
	case s.touchCh <- job:
	default:
		// Queue is full — drop. The next request that does land on
		// the worker will refresh TTL; we just lose a few seconds of
		// resolution on lastSeenAt.
		slog.Debug("session touch dropped (queue full)", "sid_prefix", sid[:8])
	}
}

func (s *Store) startTouchWorkers() {
	for i := 0; i < touchWorkerPool; i++ {
		s.touchWG.Add(1)
		go s.touchWorker()
	}
}

func (s *Store) touchWorker() {
	defer s.touchWG.Done()
	for job := range s.touchCh {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		s.applyTouch(ctx, job)
		cancel()
	}
}

func (s *Store) applyTouch(ctx context.Context, job touchJob) {
	// Read–modify–write; we accept that two concurrent Touches could
	// cross-lose lastSeenAt by a few ms — that field is informational
	// and not load-bearing.
	raw, err := s.rdb.Get(ctx, sessionKey(job.sid)).Bytes()
	if err != nil {
		// Session disappeared between auth check and touch — that's
		// fine, the next request will 401 cleanly.
		return
	}
	var p Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		return
	}
	p.LastSeenAt = job.now
	if job.ip != "" {
		p.IP = job.ip
	}
	if job.userAgent != "" {
		p.UserAgent = job.userAgent
		// Re-derive label only if UA changed materially. We keep the
		// original Label from Create() to avoid relabeling the row in
		// the user's audit list every time their browser bumps a
		// minor version.
	}
	body, err := json.Marshal(p)
	if err != nil {
		return
	}
	if err := s.rdb.Set(ctx, sessionKey(job.sid), body, s.ttl).Err(); err != nil {
		slog.Warn("session touch failed", "sid_prefix", job.sid[:8], "error", err)
	}
}

// Delete drops a single session and removes its sid from the reverse
// index. Idempotent.
func (s *Store) Delete(ctx context.Context, sid string) error {
	if !SIDRegex.MatchString(sid) {
		return ErrInvalidSID
	}
	// Read userID first so we can clean up the reverse index. Missing
	// key is fine — both ops will be no-ops.
	p, err := s.Get(ctx, sid)
	pipe := s.rdb.TxPipeline()
	pipe.Del(ctx, sessionKey(sid))
	if err == nil {
		pipe.SRem(ctx, userIndex(p.UserID), sid)
	}
	if _, execErr := pipe.Exec(ctx); execErr != nil {
		return wrapRedisErr(execErr)
	}
	return nil
}

// DeleteAllForUser fans out via the reverse index. exceptSID, if non-nil,
// preserves the named session — used by "log out other devices" so the
// caller doesn't kill themselves. Returns the number of sessions
// actually deleted.
func (s *Store) DeleteAllForUser(ctx context.Context, userID string, exceptSID *string) (int, error) {
	sids, err := s.rdb.SMembers(ctx, userIndex(userID)).Result()
	if err != nil {
		return 0, wrapRedisErr(err)
	}
	if len(sids) == 0 {
		return 0, nil
	}

	keep := ""
	if exceptSID != nil {
		keep = *exceptSID
	}

	deleted := 0
	pipe := s.rdb.TxPipeline()
	for _, sid := range sids {
		if sid == keep {
			continue
		}
		pipe.Del(ctx, sessionKey(sid))
		pipe.SRem(ctx, userIndex(userID), sid)
		deleted++
	}
	if deleted == 0 {
		return 0, nil
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, wrapRedisErr(err)
	}
	return deleted, nil
}

// ListByUser returns the projection used by /api/me/sessions. currentSID
// (if non-empty) flags the session belonging to the caller's request so
// the UI can mark it. Sessions whose JSON failed to decode are skipped
// rather than failing the entire list — corrupt entries shouldn't
// take the page down.
func (s *Store) ListByUser(ctx context.Context, userID, currentSID string) ([]SessionInfo, error) {
	sids, err := s.rdb.SMembers(ctx, userIndex(userID)).Result()
	if err != nil {
		return nil, wrapRedisErr(err)
	}
	if len(sids) == 0 {
		return []SessionInfo{}, nil
	}

	keys := make([]string, len(sids))
	for i, sid := range sids {
		keys[i] = sessionKey(sid)
	}
	values, err := s.rdb.MGet(ctx, keys...).Result()
	if err != nil {
		return nil, wrapRedisErr(err)
	}

	out := make([]SessionInfo, 0, len(sids))
	for i, v := range values {
		if v == nil {
			// Stale reverse-index entry — clean it up opportunistically.
			s.rdb.SRem(ctx, userIndex(userID), sids[i])
			continue
		}
		raw, ok := v.(string)
		if !ok {
			continue
		}
		var p Payload
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			continue
		}
		prefix := sids[i]
		if len(prefix) > 8 {
			prefix = prefix[:8]
		}
		out = append(out, SessionInfo{
			SIDPrefix:  prefix,
			Label:      p.Label,
			IP:         p.IP,
			UserAgent:  p.UserAgent,
			CreatedAt:  p.CreatedAt,
			LastSeenAt: p.LastSeenAt,
			IsCurrent:  currentSID != "" && sids[i] == currentSID,
		})
	}
	return out, nil
}

// DeleteByPrefix is used by DELETE /api/me/sessions/:prefix — the API
// never accepts full sids from clients to avoid leaking them through
// HTTP request logging on intermediaries. We resolve prefix → full sid
// by scanning the user's reverse index, which is bounded by the per-
// user session count (typically <10).
func (s *Store) DeleteByPrefix(ctx context.Context, userID, prefix string) (bool, error) {
	if len(prefix) < 4 {
		// Refuse short prefixes — too easy to collide and let one
		// user revoke another (we already filter by userID, but
		// defense in depth keeps the API contract tight).
		return false, ErrInvalidSID
	}
	sids, err := s.rdb.SMembers(ctx, userIndex(userID)).Result()
	if err != nil {
		return false, wrapRedisErr(err)
	}
	for _, sid := range sids {
		if len(sid) >= len(prefix) && sid[:len(prefix)] == prefix {
			if err := s.Delete(ctx, sid); err != nil {
				return false, err
			}
			return true, nil
		}
	}
	return false, nil
}

// wrapRedisErr classifies a low-level Redis error as ErrStoreUnavailable
// while leaving sentinel errors like redis.Nil untouched (those are
// caller-handled). Anything else is treated as infrastructure
// unavailability — the auth middleware will surface 503.
func wrapRedisErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, redis.Nil) {
		return err
	}
	return errors.Join(ErrStoreUnavailable, err)
}
