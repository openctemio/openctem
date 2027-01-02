// Package durablejob holds background jobs that must not be lost: rows
// written in the same database transaction as the change that needs them,
// and run by a worker that retries them (server/docs/architecture/durable-jobs.md).
package durablejob

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Kind names what a job does.
type Kind string

// The kinds (the table's CHECK constraint lists the same values).
const (
	KindJiraStatusSync   Kind = "jira_status_sync"
	KindGitHubStatusSync Kind = "github_status_sync"
	KindInvitationEmail  Kind = "invitation_email"
	// KindCIRejudge re-judges the CI runs a final decision may reopen.
	KindCIRejudge Kind = "ci_rejudge"
	// KindFindingRecheck is a fix report whose check is not queued yet. The
	// subject is the finding. No job worker claims it: the retest scheduler
	// does (server/internal/app/retest/held.go).
	KindFindingRecheck Kind = "finding_recheck"
	// KindAuditEntry writes one audit entry; the subject is the entry's id.
	KindAuditEntry Kind = "audit_entry"
)

// KeepsFirst reports whether a pending job stays as it is when a job for the
// same subject is queued: an audit entry's id names one entry, so the first one
// is the entry. Every other kind takes the newest payload.
func (k Kind) KeepsFirst() bool { return k == KindAuditEntry }

// Job is a job to queue. SubjectID is the finding or invitation it is
// about; Payload is kind-specific and sealed when it holds a secret.
type Job struct {
	Kind      Kind
	TenantID  shared.ID
	SubjectID shared.ID
	Payload   string
}

// Claimed is a job a worker holds. Attempts counts this run.
type Claimed struct {
	Job
	ID       shared.ID
	Attempts int
}

// Store persists and claims jobs.
type Store interface {
	// Claim takes up to limit due jobs of the given kinds for lease.
	Claim(ctx context.Context, kinds []Kind, limit int, lease time.Duration) ([]Claimed, error)
	// Complete removes a job that ran.
	Complete(ctx context.Context, j Claimed) error
	// Retry makes a job due again at the given time.
	Retry(ctx context.Context, j Claimed, at time.Time, reason string) error
	// Bury keeps a job that will not be retried, without its payload.
	Bury(ctx context.Context, j Claimed, reason string) error
}

// MaxDelay is the longest time a job waits: no retry and no delayed job is
// due later than this after it was written.
const MaxDelay = time.Hour

type ctxKey struct{}

// WithEnqueue returns a context that asks the repository write it is passed
// to (and only a write that changed a row) to queue jobs in its transaction.
func WithEnqueue(ctx context.Context, jobs ...Job) context.Context {
	if len(jobs) == 0 {
		return ctx
	}
	prev := FromContext(ctx)
	all := make([]Job, 0, len(prev)+len(jobs))
	all = append(all, prev...)
	all = append(all, jobs...)
	return context.WithValue(ctx, ctxKey{}, all)
}

// FromContext returns the jobs WithEnqueue put on ctx.
func FromContext(ctx context.Context) []Job {
	jobs, _ := ctx.Value(ctxKey{}).([]Job)
	return jobs
}

// FindingRecheckJobs are the markers of findings reported fixed, written with
// the status change so a fix report is never left without its check.
func FindingRecheckJobs(tenantID shared.ID, findingIDs []shared.ID) []Job {
	jobs := make([]Job, 0, len(findingIDs))
	for _, id := range findingIDs {
		jobs = append(jobs, Job{Kind: KindFindingRecheck, TenantID: tenantID, SubjectID: id})
	}
	return jobs
}

type movedKey struct{}

// WithEnqueueMoved returns a context that asks the status write of findings it
// is passed to to queue, in its transaction, the jobs fn makes from the ids of
// the findings the write moved. A write that moved nothing queues nothing.
func WithEnqueueMoved(ctx context.Context, fn func(moved []shared.ID) ([]Job, error)) context.Context {
	return context.WithValue(ctx, movedKey{}, fn)
}

// MovedJobs are the jobs WithEnqueueMoved asks for after a write that moved
// these findings.
func MovedJobs(ctx context.Context, moved []shared.ID) ([]Job, error) {
	fn, _ := ctx.Value(movedKey{}).(func([]shared.ID) ([]Job, error))
	if fn == nil || len(moved) == 0 {
		return nil, nil
	}
	return fn(moved)
}

// StatusSyncJobs are the outbound ticket status pushes for a finding whose
// status changed. A finding links to at most one provider; the push for the
// other one is a no-op.
func StatusSyncJobs(tenantID, findingID shared.ID) []Job {
	return []Job{
		{Kind: KindJiraStatusSync, TenantID: tenantID, SubjectID: findingID},
		{Kind: KindGitHubStatusSync, TenantID: tenantID, SubjectID: findingID},
	}
}
