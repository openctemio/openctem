package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Running a failed report again (docs/specs/failed-report-runs-again.md).

// reportJobSQL says whether report ir has a job with cond (on j). Two halves,
// so each is read by its unique index (segments, commit).
func reportJobSQL(cond string) string {
	half := func(seq string) string {
		return `EXISTS (SELECT 1 FROM ingest_jobs j WHERE j.ingest_report_id = ir.id AND j.segment_seq ` + seq + ` AND ` + cond + `)`
	}
	return `(` + half("IS NULL") + ` OR ` + half("IS NOT NULL") + `)`
}

// runAgainDueSQL: failed report ir is due for the server's own attempt at time
// $2 with version $3: its planned time came, or this version never tried it, and
// the time it is kept is not over (the cleanup may not have run yet). A report
// the worker refused is never due. One that failed before reasons were kept is
// judged by its jobs.
var runAgainDueSQL = `(ir.fail_reason = 'not_saved' OR (ir.fail_reason IS NULL AND NOT ` + reportJobSQL(`j.public_error = 'report_dropped'`) + `))
	AND (ir.redrive_at <= $2 OR NOT ($3 = ANY(ir.tried_versions)))
	AND ` + reportKeptSQL("COALESCE(ir.failed_at, ir.updated_at)", "$2::timestamptz")

// DueToRunAgain lists the failed reports the server runs again now, of every
// organization that is not skipped (platform housekeeping), at most limit.
func (r *IngestReportRepository) DueToRunAgain(ctx context.Context, now time.Time, version string, skip []shared.ID, limit int,
) ([]ingestreport.FailedReport, error) {
	skipped := make([]string, 0, len(skip))
	for _, id := range skip {
		skipped = append(skipped, id.String())
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT ir.id, ir.tenant_id FROM ingest_reports ir
		WHERE ir.state = 'failed' AND ir.tenant_id <> ALL($1::uuid[]) AND `+runAgainDueSQL+`
		ORDER BY ir.redrive_at NULLS LAST, ir.id
		LIMIT $4`, pq.Array(skipped), now, version, limit)
	if err != nil {
		return nil, fmt.Errorf("list reports to run again: %w", err)
	}
	return scanFailedReports(rows)
}

func scanFailedReports(rows *sql.Rows) ([]ingestreport.FailedReport, error) {
	defer func() { _ = rows.Close() }()
	var out []ingestreport.FailedReport
	for rows.Next() {
		var id, tenant string
		if err := rows.Scan(&id, &tenant); err != nil {
			return nil, fmt.Errorf("scan a failed ingest report: %w", err)
		}
		var (
			f   ingestreport.FailedReport
			err error
		)
		if f.ID, err = shared.IDFromString(id); err != nil {
			return nil, err
		}
		if f.TenantID, err = shared.IDFromString(tenant); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// RunAgain puts a failed report back on the queue, takes it off its step run's
// count and gives its dead jobs a fresh retry budget, in one transaction: a
// report is never queued without a job, nor a job without its report. While a
// job of it still runs nothing changes: that job may be about to die, and
// would leave the report queued with nothing to run. When every segment is
// stored, the commit runs again to finish it.
func (r *IngestReportRepository) RunAgain(ctx context.Context, rep ingestreport.FailedReport, a ingestreport.Attempt) (bool, error) {
	due := `($5::boolean IS FALSE OR (` + runAgainDueSQL + `))`
	ok, err := r.changeAndCount(ctx, rep.ID, -1, func(tx *sql.Tx) error { return requeueReportJobs(ctx, tx, rep) }, `
		UPDATE ingest_reports ir
		SET state = CASE WHEN committed_at IS NULL THEN 'receiving' ELSE 'queued' END,
			expires_at = GREATEST(expires_at, $4), updated_at = NOW(),
			failed_at = COALESCE(failed_at, updated_at),
			redrive_count = redrive_count + CASE WHEN redrive_at <= $2 THEN 1 ELSE 0 END, redrive_at = NULL,
			tried_versions = CASE WHEN $3 = ANY(tried_versions) THEN tried_versions ELSE array_append(tried_versions, $3::text) END
		WHERE ir.id = $1 AND ir.tenant_id = $6 AND ir.state = 'failed' AND NOT `+reportJobSQL(`j.status = 'processing'`)+` AND `+due,
		rep.ID.String(), a.Now, a.Version, a.ExpiresAt, a.Automatic, rep.TenantID.String())
	if err != nil {
		return false, fmt.Errorf("run ingest report again: %w", err)
	}
	return ok, nil
}

// requeueReportJobs makes a report's dead jobs pending, or its commit when no
// other job is left to run.
func requeueReportJobs(ctx context.Context, tx *sql.Tx, rep ingestreport.FailedReport) error {
	const requeue = `
		UPDATE ingest_jobs
		SET status = 'pending', attempts = 0, error = NULL, public_error = NULL, available_at = NOW(),
			locked_by = NULL, locked_at = NULL, updated_at = NOW()
		WHERE ingest_report_id = $1 AND tenant_id = $2 AND `
	n := int64(0)
	for _, dead := range []string{`segment_seq IS NULL AND status = 'dead'`, `segment_seq IS NOT NULL AND status = 'dead'`} {
		res, err := tx.ExecContext(ctx, requeue+dead, rep.ID.String(), rep.TenantID.String())
		if err != nil {
			return fmt.Errorf("requeue the report's jobs: %w", err)
		}
		changed, err := res.RowsAffected()
		if err != nil {
			return err
		}
		n += changed
	}
	if n > 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, requeue+`segment_seq IS NULL AND status = 'completed'
		AND NOT EXISTS (SELECT 1 FROM ingest_jobs o WHERE o.ingest_report_id = $1 AND o.segment_seq IS NOT NULL AND o.status = 'pending')`, rep.ID.String(), rep.TenantID.String()); err != nil {
		return fmt.Errorf("requeue the report's commit: %w", err)
	}
	return nil
}
