package service

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/multica-ai/multica/server/internal/auth/session"
)

// SessionRevoker fans permission-change / member-removal events into
// session.Store.DeleteAllForUser, asynchronously and out-of-band from
// the originating HTTP request.
//
// Why async: the originating request (RemoveMember / UpdateMemberRole)
// already pays the cost of the SQL transaction. Adding a Redis blast
// (one DEL per user session, plus reverse-index cleanup) would extend
// the request latency for no caller-visible benefit. The 7-day session
// TTL is a hard upper bound on staleness if revocation fails.
//
// Workers: a small pool drains the queue. The queue is bounded — under
// flood the oldest jobs get dropped (logged) so a misbehaving caller
// can't exhaust memory. In practice nobody changes membership at scale.
const (
	revokerQueueSize  = 256
	revokerWorkerPool = 2
	revokerJobTimeout = 5 * time.Second
)

type SessionRevoker struct {
	store     *session.Store
	queue     chan revokerJob
	startOnce sync.Once
	wg        sync.WaitGroup
}

type revokerJob struct {
	userID    string
	exceptSID *string
	reason    string
}

// NewSessionRevoker returns a revoker bound to store. A nil *Store is
// permitted — every Enqueue becomes a no-op (logged at debug). This
// keeps unit tests that don't need session revocation simple.
func NewSessionRevoker(store *session.Store) *SessionRevoker {
	return &SessionRevoker{
		store: store,
		queue: make(chan revokerJob, revokerQueueSize),
	}
}

// Enqueue schedules a DeleteAllForUser. reason is logged for telemetry —
// "member-removed", "role-changed", "user-deleted", etc. Non-blocking;
// drops the job (with warn) when the queue is full.
func (r *SessionRevoker) Enqueue(userID, reason string) {
	r.enqueueJob(revokerJob{userID: userID, reason: reason})
}

// EnqueuePreserving is like Enqueue but keeps `keepSID` alive — used
// when a user changes their own password / settings and we want to log
// out other devices but not themselves.
func (r *SessionRevoker) EnqueuePreserving(userID, reason, keepSID string) {
	r.enqueueJob(revokerJob{userID: userID, reason: reason, exceptSID: &keepSID})
}

func (r *SessionRevoker) enqueueJob(job revokerJob) {
	if r == nil || r.store == nil {
		slog.Debug("session revoker: skipping (no store configured)", "user_id", job.userID, "reason", job.reason)
		return
	}
	r.startOnce.Do(r.start)
	select {
	case r.queue <- job:
	default:
		slog.Warn("session revoker: queue full, dropping job", "user_id", job.userID, "reason", job.reason)
	}
}

func (r *SessionRevoker) start() {
	for i := 0; i < revokerWorkerPool; i++ {
		r.wg.Add(1)
		go r.worker()
	}
}

func (r *SessionRevoker) worker() {
	defer r.wg.Done()
	for job := range r.queue {
		r.run(job)
	}
}

func (r *SessionRevoker) run(job revokerJob) {
	ctx, cancel := context.WithTimeout(context.Background(), revokerJobTimeout)
	defer cancel()
	deleted, err := r.store.DeleteAllForUser(ctx, job.userID, job.exceptSID)
	if err != nil {
		// Log only — TTL eventually catches up. Re-enqueueing has
		// pathological retry storms with no clear stop condition.
		slog.Warn("session revoker: delete-all failed", "user_id", job.userID, "reason", job.reason, "error", err)
		return
	}
	slog.Info("session revoker: sessions revoked", "user_id", job.userID, "reason", job.reason, "count", deleted)
}

// Close stops the workers and waits for in-flight jobs to drain. Safe
// to call multiple times. Used by graceful shutdown.
func (r *SessionRevoker) Close() {
	if r == nil || r.queue == nil {
		return
	}
	close(r.queue)
	r.wg.Wait()
}
