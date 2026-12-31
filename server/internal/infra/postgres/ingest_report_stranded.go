package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
)

// strandedReportSQL says whether report ir will never finish by itself: no job
// of it waits or runs, and either a job is dead (the server stopped before it
// failed the report) or the finish was claimed and cut off. idle is the
// parameter with the seconds it must not have changed for: a report that was
// just put back on the queue changed, so a check that waited for its row sees
// that even when it does not see the new state of its jobs.
func strandedReportSQL(idle string) string {
	return `ir.state IN ('receiving', 'queued', 'processing')
		AND ir.updated_at < NOW() - ` + idle + `::float8 * interval '1 second'
		AND (ir.state = 'processing' OR ` + reportJobSQL(`j.status = 'dead'`) + `)
		AND NOT ` + reportJobSQL(`j.status IN ('pending', 'processing')`)
}

// ListStranded lists the unfinished reports nothing works on any more, of
// every organization (platform housekeeping), oldest first.
func (r *IngestReportRepository) ListStranded(ctx context.Context, idle time.Duration, limit int) ([]ingestreport.FailedReport, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT ir.id, ir.tenant_id FROM ingest_reports ir WHERE `+strandedReportSQL("$1")+`
		ORDER BY ir.updated_at, ir.id LIMIT $2`, idle.Seconds(), limit)
	if err != nil {
		return nil, fmt.Errorf("list stranded ingest reports: %w", err)
	}
	return scanFailedReports(rows)
}

// FailStranded marks a stranded report failed at its last change, which is when
// it was left behind, and counts it on its step run, in one transaction. Its data
// is kept 30 days from now (failedKeptSinceSQL). Unlike MarkFailed it changes
// nothing when the count fails: the next look finds the report again.
func (r *IngestReportRepository) FailStranded(ctx context.Context, rep ingestreport.FailedReport, idle time.Duration, f ingestreport.Failure) (bool, error) {
	ok, err := r.changeAndCount(ctx, rep.ID, 1, nil, `UPDATE ingest_reports ir SET `+reportFailedSetSQL("updated_at")+`, stranded_at = NOW()
		WHERE ir.id = $1 AND ir.tenant_id = $5 AND `+strandedReportSQL("$4"),
		rep.ID.String(), string(f.Reason), f.Version, idle.Seconds(), rep.TenantID.String())
	if err != nil {
		return false, fmt.Errorf("fail a stranded ingest report: %w", err)
	}
	return ok, nil
}
