package controller

// Reads the changes of linked Jira tickets
// (docs/specs/jira-changes-without-webhook.md).

import (
	"context"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/internal/safego"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// jiraReadStore leases connections that are due and stores the results.
type jiraReadStore interface {
	ClaimDue(ctx context.Context, limit int, lease time.Duration) ([]jira.ChangeRead, error)
	FinishRead(ctx context.Context, r jira.ChangeRead, res jira.ReadResult) error
	Purge(ctx context.Context) (int64, error)
}

// jiraChangeSource reads one connection (*jira.SyncService).
type jiraChangeSource interface {
	ReadChanges(ctx context.Context, r jira.ChangeRead) jira.ReadResult
}

const (
	// jiraReadWorkers connections are read at the same time per replica.
	jiraReadWorkers = 8
	// jiraReadTimeout ends a round; the lease outlives it, so no other
	// replica starts on the same connection meanwhile.
	jiraReadTimeout = 2 * time.Minute
	jiraReadLease   = 3 * time.Minute
	jiraPurgeEvery  = time.Hour
)

// JiraChangeReadController starts a round for each connection that is due.
// Every replica runs it: the lease, not an exclusive controller, keeps a
// connection to one replica. Rounds run beside the tick, so a slow site takes
// one worker and delays nobody else.
type JiraChangeReadController struct {
	store    jiraReadStore
	source   jiraChangeSource
	orgs     tenantdom.AccessGate
	interval time.Duration
	logger   *logger.Logger

	workers   chan struct{}
	running   sync.WaitGroup
	purgedAt  time.Time
	leaseTime time.Duration
}

// NewJiraChangeReadController creates the controller. orgs keeps a suspended
// organization's connections unread (nil: every organization is read).
func NewJiraChangeReadController(store jiraReadStore, source jiraChangeSource, orgs tenantdom.AccessGate, log *logger.Logger) *JiraChangeReadController {
	return &JiraChangeReadController{store: store, source: source, orgs: orgs, interval: 10 * time.Second, logger: log,
		workers: make(chan struct{}, jiraReadWorkers), leaseTime: jiraReadLease}
}

// Name returns the controller name.
func (c *JiraChangeReadController) Name() string { return "jira-change-reads" }

// Interval returns how often due connections are looked for.
func (c *JiraChangeReadController) Interval() time.Duration { return c.interval }

// Reconcile starts a round for as many due connections as there are free
// workers, and returns without waiting for them.
func (c *JiraChangeReadController) Reconcile(ctx context.Context) (int, error) {
	if time.Since(c.purgedAt) >= jiraPurgeEvery {
		c.purgedAt = time.Now()
		if _, err := c.store.Purge(ctx); err != nil {
			c.logger.Warn("jira changes: old records were not removed", "error", err)
		}
	}
	free := cap(c.workers) - len(c.workers)
	if free == 0 {
		return 0, nil
	}
	reads, err := c.store.ClaimDue(ctx, free, c.leaseTime)
	if err != nil {
		return 0, err
	}
	for _, r := range reads {
		c.workers <- struct{}{} // never blocks: only this tick adds workers
		c.running.Add(1)
		// Not the tick's context: it ends with the tick. A round cut off by a
		// stop is repeated when its lease ends.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), jiraReadTimeout)
		safego.Go(c.logger, "jira-change-read", func() {
			defer c.running.Done()
			defer func() { <-c.workers }()
			defer cancel()
			c.read(rctx, r)
		})
	}
	return len(reads), nil
}

func (c *JiraChangeReadController) read(ctx context.Context, r jira.ChangeRead) {
	if c.orgs != nil {
		if err := c.orgs.CheckAccess(ctx, r.TenantID); err != nil {
			// Suspended, or not known: look again when the lease ends.
			c.logger.Debug("jira changes: organization not readable", "tenant_id", r.TenantID.String(), "error", err)
			return
		}
	}
	res := c.source.ReadChanges(ctx, r)
	if res.Problem != "" {
		c.logger.Warn("jira changes could not all be read", "tenant_id", r.TenantID.String(),
			"integration_id", r.IntegrationID.String(), "problem", res.Problem, "next_in", res.NextIn.String())
	}
	// Stored also when the round used up its time.
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := c.store.FinishRead(sctx, r, res); err != nil {
		c.logger.Error("jira changes: the round could not be stored", "integration_id", r.IntegrationID.String(), "error", err)
	}
}

// Wait blocks until every running round has ended (tests).
func (c *JiraChangeReadController) Wait() { c.running.Wait() }
