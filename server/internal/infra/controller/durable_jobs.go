package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Durable jobs (server/docs/architecture/durable-jobs.md): rows queued in the
// transaction of the change that needs them, claimed with FOR UPDATE SKIP
// LOCKED, so every replica may run this controller; a job runs on one.

const (
	durableJobBatch       = 50
	durableJobLease       = 2 * time.Minute
	durableJobRunTimeout  = time.Minute
	durableJobMaxAttempts = 8
	durableJobBaseBackoff = 30 * time.Second
	durableJobMaxBackoff  = durablejob.MaxDelay
)

// DurableJobHandler runs one job. An error that reports Permanent() true is
// not retried. One that reports Waiting() true (its connection is tested again
// by itself) is retried at most hourly and never given up.
type DurableJobHandler func(ctx context.Context, j durablejob.Claimed) error

// DurableJobsController runs due durable jobs.
type DurableJobsController struct {
	store    durablejob.Store
	handlers map[durablejob.Kind]DurableJobHandler
	interval time.Duration
	logger   *logger.Logger
	now      func() time.Time
	name     string
	// drain claims batches until none is due.
	drain bool
}

// NewDurableJobsController creates the controller. Only kinds with a handler
// are claimed: a replica without SMTP leaves invitation e-mails to one with
// it, and they wait rather than fail.
func NewDurableJobsController(store durablejob.Store, handlers map[durablejob.Kind]DurableJobHandler, interval time.Duration, log *logger.Logger) *DurableJobsController {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	return &DurableJobsController{store: store, handlers: handlers, interval: interval, logger: log, now: time.Now, name: "durable-jobs"}
}

// NewAuditEntriesController creates the writer of queued audit entries. It is
// a worker of its own, so a slow ticket system does not hold up the audit log,
// and it goes on until no entry is due: a large intake queues many at once.
func NewAuditEntriesController(store durablejob.Store, write DurableJobHandler, interval time.Duration, log *logger.Logger) *DurableJobsController {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	c := NewDurableJobsController(store, map[durablejob.Kind]DurableJobHandler{durablejob.KindAuditEntry: write}, interval, log)
	c.name, c.drain = "audit-entries", true
	return c
}

// Name returns the controller name.
func (c *DurableJobsController) Name() string { return c.name }

// Interval returns how often due jobs are claimed.
func (c *DurableJobsController) Interval() time.Duration { return c.interval }

// Reconcile claims a batch of due jobs and runs them; with drain, batch after
// batch until one is not full or completes nothing.
func (c *DurableJobsController) Reconcile(ctx context.Context) (int, error) {
	total := 0
	for {
		claimed, done, err := c.batch(ctx)
		total += done
		if err != nil || !c.drain || claimed < durableJobBatch || done == 0 {
			return total, err
		}
	}
}

// batch runs one batch and returns how many jobs it claimed and completed.
func (c *DurableJobsController) batch(ctx context.Context) (claimed, done int, err error) {
	kinds := make([]durablejob.Kind, 0, len(c.handlers))
	for k := range c.handlers {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	jobs, err := c.store.Claim(ctx, kinds, durableJobBatch, durableJobLease)
	if err != nil {
		return 0, 0, err
	}
	for _, j := range jobs {
		if ctx.Err() != nil {
			// Unfinished jobs are claimed again once their lease passes.
			return len(jobs), done, ctx.Err()
		}
		if c.run(ctx, j) {
			done++
		}
	}
	return len(jobs), done, nil
}

// run runs one job and records the outcome; true when it completed.
func (c *DurableJobsController) run(ctx context.Context, j durablejob.Claimed) bool {
	runCtx, cancel := context.WithTimeout(ctx, durableJobRunTimeout)
	err := c.handlers[j.Kind](runCtx, j)
	cancel()
	log := c.logger.With("job_id", j.ID.String(), "kind", string(j.Kind), "tenant_id", j.TenantID.String(), "attempt", j.Attempts)
	if err == nil {
		if cerr := c.store.Complete(ctx, j); cerr != nil {
			// The job ran; it runs again when its lease passes. Handlers are
			// idempotent (a status push) or at-least-once (an e-mail).
			log.Error("durable job ran but could not be completed", "error", cerr)
		}
		return true
	}
	var perm interface{ Permanent() bool }
	var wait interface{ Waiting() bool }
	waiting := errors.As(err, &wait) && wait.Waiting()
	if (errors.As(err, &perm) && perm.Permanent()) || (j.Attempts >= durableJobMaxAttempts && !waiting) {
		log.Error("durable job given up", "error", err)
		if berr := c.store.Bury(ctx, j, err.Error()); berr != nil {
			log.Error("durable job could not be marked dead", "error", berr)
		}
		return false
	}
	at := c.now().Add(durableJobBackoff(j.Attempts))
	log.Warn("durable job failed, retrying", "error", err, "next_attempt_at", at)
	if rerr := c.store.Retry(ctx, j, at, err.Error()); rerr != nil {
		log.Error("durable job could not be rescheduled", "error", rerr)
	}
	return false
}

// durableJobBackoff is 30 s doubled per attempt, at most an hour.
func durableJobBackoff(attempts int) time.Duration {
	d := durableJobBaseBackoff
	for i := 1; i < attempts && d < durableJobMaxBackoff; i++ {
		d *= 2
	}
	return min(d, durableJobMaxBackoff)
}

// String helps logs and tests.
func (c *DurableJobsController) String() string {
	return fmt.Sprintf("%s(%d kinds)", c.name, len(c.handlers))
}
