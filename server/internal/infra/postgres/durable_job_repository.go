package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// DurableJobRepository stores durable jobs (durable_jobs).
type DurableJobRepository struct {
	db *DB
}

// NewDurableJobRepository creates the repository.
func NewDurableJobRepository(db *DB) *DurableJobRepository {
	return &DurableJobRepository{db: db}
}

var _ durablejob.Store = (*DurableJobRepository)(nil)

// insertDurableJobsTx queues jobs in tx, due now (insertDelayedJobsTx).
func insertDurableJobsTx(ctx context.Context, tx *sql.Tx, jobs []durablejob.Job) error {
	return insertDelayedJobsTx(ctx, tx, 0, jobs)
}

// insertDelayedJobsTx queues jobs in tx, due after delay. A pending job for
// the same kind and subject is replaced (payload and due time): its subject
// changed again before it ran, and the newest payload wins (a rotated
// invitation token); with a delay the due time moves out again, so a burst
// of changes to one subject runs once (a bulk decision re-judges once). A
// delay above durablejob.MaxDelay is refused.
func insertDelayedJobsTx(ctx context.Context, tx *sql.Tx, delay time.Duration, jobs []durablejob.Job) error {
	if delay > durablejob.MaxDelay {
		return fmt.Errorf("queue durable jobs: delay %s is longer than %s", delay, durablejob.MaxDelay)
	}
	delay = max(delay, 0)
	for _, j := range jobs {
		var payload any
		if j.Payload != "" {
			payload = j.Payload
		}
		conflict := `DO UPDATE SET payload = EXCLUDED.payload, next_attempt_at = EXCLUDED.next_attempt_at,
				created_at = LEAST(durable_jobs.created_at, now())
			WHERE durable_jobs.tenant_id = EXCLUDED.tenant_id`
		if j.Kind.KeepsFirst() {
			conflict = `DO NOTHING`
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO durable_jobs (tenant_id, kind, subject_id, payload, next_attempt_at)
			VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))
			ON CONFLICT (kind, subject_id) WHERE status = 'pending'
			`+conflict,
			j.TenantID.String(), string(j.Kind), j.SubjectID.String(), payload, delay.Seconds()); err != nil {
			return fmt.Errorf("queue %s job: %w", j.Kind, err)
		}
	}
	return nil
}

// enqueueContextJobsTx queues the jobs durablejob.WithEnqueue put on ctx,
// when the write before it changed a row.
func enqueueContextJobsTx(ctx context.Context, tx *sql.Tx, res sql.Result) error {
	jobs := durablejob.FromContext(ctx)
	if len(jobs) == 0 {
		return nil
	}
	if res != nil {
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("rows affected: %w", err)
		}
		if n == 0 {
			return nil
		}
	}
	return insertDurableJobsTx(ctx, tx, jobs)
}

// enqueueContextJobsForTx queues the jobs on ctx after a guarded status
// write over attempted that changed moved: a job about one of the attempted
// findings only when that finding moved (a finding the guard left alone
// queues no push), any other job when the write changed a row.
func enqueueContextJobsForTx(ctx context.Context, tx *sql.Tx, attempted, moved []shared.ID) error {
	jobs := durablejob.FromContext(ctx)
	if len(jobs) == 0 || len(moved) == 0 {
		return nil
	}
	tried := make(map[shared.ID]bool, len(attempted))
	for _, id := range attempted {
		tried[id] = true
	}
	in := make(map[shared.ID]bool, len(moved))
	for _, id := range moved {
		in[id] = true
	}
	keep := make([]durablejob.Job, 0, len(jobs))
	for _, j := range jobs {
		if in[j.SubjectID] || !tried[j.SubjectID] {
			keep = append(keep, j)
		}
	}
	return insertDurableJobsTx(ctx, tx, keep)
}

// Enqueue queues jobs outside any other write, due after delay (a decision
// already committed asks for a re-judge). All or none are queued.
func (r *DurableJobRepository) Enqueue(ctx context.Context, delay time.Duration, jobs ...durablejob.Job) error {
	if len(jobs) == 0 {
		return nil
	}
	return r.db.Transaction(ctx, func(tx *sql.Tx) error { return insertDelayedJobsTx(ctx, tx, delay, jobs) })
}

// EnqueueInstead queues jobs, due now, and takes back the pending job of the
// same kind and subject as instead, in one transaction. A job a worker is
// running already is left to it.
func (r *DurableJobRepository) EnqueueInstead(ctx context.Context, instead durablejob.Job, jobs ...durablejob.Job) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := insertDurableJobsTx(ctx, tx, jobs); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM durable_jobs WHERE tenant_id = $1 AND kind = $2 AND subject_id = $3 AND status = 'pending'`,
			instead.TenantID.String(), string(instead.Kind), instead.SubjectID.String()); err != nil {
			return fmt.Errorf("take back %s job: %w", instead.Kind, err)
		}
		return nil
	})
}

// Claim (see durablejob.Store). A processing job whose lease passed is due
// again: its worker died before finishing it. Times stored while the server
// clock ran ahead do not hold a job back: a new job says when it was written,
// a retry is never due later than durablejob.MaxDelay.
func (r *DurableJobRepository) Claim(ctx context.Context, kinds []durablejob.Kind, limit int, lease time.Duration) ([]durablejob.Claimed, error) {
	if len(kinds) == 0 || limit <= 0 {
		return nil, nil
	}
	ks := make([]string, len(kinds))
	for i, k := range kinds {
		ks[i] = string(k)
	}
	tolerance := pgSeconds(shared.ClockTolerance)
	// The worker of a running job may be alive: the lease starts again now.
	if _, err := r.db.ExecContext(ctx, `
		UPDATE durable_jobs SET locked_until = now() + make_interval(secs => $2)
		 WHERE kind = ANY($1) AND status = 'processing'
		   AND locked_until > now() + make_interval(secs => $2) + $3::interval`,
		pq.Array(ks), lease.Seconds(), tolerance); err != nil {
		return nil, fmt.Errorf("correct durable job leases: %w", err)
	}
	rows, err := r.db.QueryContext(ctx, `
		WITH due AS MATERIALIZED (SELECT id FROM durable_jobs
		         WHERE kind = ANY($1)
		           AND ((status = 'pending' AND (next_attempt_at <= now()
		                  OR next_attempt_at > now() + $4::interval + $5::interval
		                  OR (attempts = 0 AND created_at > now() + $5::interval)))
		             OR (status = 'processing' AND locked_until < now()))
		         ORDER BY next_attempt_at
		         LIMIT $2
		         FOR UPDATE SKIP LOCKED)
		UPDATE durable_jobs d
		   SET status = 'processing', attempts = d.attempts + 1,
		       locked_until = now() + make_interval(secs => $3)
		  FROM due
		 WHERE d.id = due.id
		RETURNING d.id, d.tenant_id, d.kind, d.subject_id, COALESCE(d.payload, ''), d.attempts`,
		pq.Array(ks), limit, lease.Seconds(), pgSeconds(durablejob.MaxDelay), tolerance)
	if err != nil {
		return nil, fmt.Errorf("claim durable jobs: %w", err)
	}
	defer rows.Close()
	var out []durablejob.Claimed
	for rows.Next() {
		var id, tenant, subject, kind string
		var c durablejob.Claimed
		if err := rows.Scan(&id, &tenant, &kind, &subject, &c.Payload, &c.Attempts); err != nil {
			return nil, fmt.Errorf("scan durable job: %w", err)
		}
		c.ID, c.TenantID, c.SubjectID = shared.MustIDFromString(id), shared.MustIDFromString(tenant), shared.MustIDFromString(subject)
		c.Kind = durablejob.Kind(kind)
		out = append(out, c)
	}
	return out, rows.Err()
}

// Complete (see durablejob.Store).
func (r *DurableJobRepository) Complete(ctx context.Context, j durablejob.Claimed) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM durable_jobs WHERE id = $1 AND tenant_id = $2`,
		j.ID.String(), j.TenantID.String()); err != nil {
		return fmt.Errorf("complete durable job: %w", err)
	}
	return nil
}

// Retry (see durablejob.Store). When a newer pending job for the same
// subject was queued while this one ran, that one supersedes it.
func (r *DurableJobRepository) Retry(ctx context.Context, j durablejob.Claimed, at time.Time, reason string) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		var newer bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM durable_jobs
			                WHERE tenant_id = $1 AND kind = $2 AND subject_id = $3 AND status = 'pending')`,
			j.TenantID.String(), string(j.Kind), j.SubjectID.String()).Scan(&newer); err != nil {
			return fmt.Errorf("retry durable job: %w", err)
		}
		if newer {
			_, err := tx.ExecContext(ctx, `DELETE FROM durable_jobs WHERE id = $1 AND tenant_id = $2`, j.ID.String(), j.TenantID.String())
			return err
		}
		_, err := tx.ExecContext(ctx, `
			UPDATE durable_jobs SET status = 'pending', next_attempt_at = $3, locked_until = NULL, last_error = LEFT($4, 1000)
			 WHERE id = $1 AND tenant_id = $2`, j.ID.String(), j.TenantID.String(), at, reason)
		if err != nil {
			return fmt.Errorf("retry durable job: %w", err)
		}
		return nil
	})
}

// Bury (see durablejob.Store). The payload is cleared: a sealed invitation
// token has no use once the job is given up.
func (r *DurableJobRepository) Bury(ctx context.Context, j durablejob.Claimed, reason string) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE durable_jobs SET status = 'dead', payload = NULL, locked_until = NULL, last_error = LEFT($3, 1000)
		 WHERE id = $1 AND tenant_id = $2`, j.ID.String(), j.TenantID.String(), reason); err != nil {
		return fmt.Errorf("bury durable job: %w", err)
	}
	return nil
}
