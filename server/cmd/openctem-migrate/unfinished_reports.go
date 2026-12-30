package main

import (
	"context"
	"database/sql"
	"time"
)

// unfinishedReportsLimit bounds the count of unfinishedReportsNotice.
const unfinishedReportsLimit = 10 * time.Second

// unfinishedReportsSQL counts the sensor reports nothing works on any more and
// that did not change for the 30 days a failed report is kept: no job of them
// waits or runs, and a job was given up on or the finish was cut off.
var unfinishedReportsSQL = `SELECT count(*) FROM public.ingest_reports ir
	WHERE ir.state IN ('receiving', 'queued', 'processing') AND ir.updated_at < now() - interval '30 days'
	AND (ir.state = 'processing' OR ` + reportHasJob("'dead'") + `)
	AND NOT ` + reportHasJob("'pending', 'processing'")

// reportHasJob asks in two halves, each of which has an index.
func reportHasJob(status string) string {
	half := `EXISTS (SELECT 1 FROM public.ingest_jobs j WHERE j.ingest_report_id = ir.id AND j.status IN (` + status + `) AND j.segment_seq IS `
	return `(` + half + `NULL) OR ` + half + `NOT NULL))`
}

// unfinishedReportsNotice says how many sensor reports the first start of this
// version gives up on and removes with their stored data. It reads only, never
// fails the upgrade and is silent when there are none.
func unfinishedReportsNotice(ctx context.Context, db *sql.DB, limit time.Duration, logf func(string, ...any)) {
	var known bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.ingest_reports') IS NOT NULL
			AND to_regclass('public.ingest_jobs') IS NOT NULL`).Scan(&known); err != nil || !known {
		return // nothing to count, or a broken connection: the migration's own error
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var n int64
	if err := db.QueryRowContext(ctx, unfinishedReportsSQL).Scan(&n); err != nil {
		logf("sensor reports: those left unfinished could not be counted beforehand; the upgrade goes on")
		return
	}
	if n > 0 {
		logf("sensor reports: %d were left unfinished more than 30 days ago; the first start of this version marks them as not saved and removes their stored data", n)
		logf("  a backup made before the upgrade still holds that data")
	}
}
