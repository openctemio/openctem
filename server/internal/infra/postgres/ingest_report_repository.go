package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// IngestReportRepository implements ingestreport.Repository (RFC-026).
type IngestReportRepository struct {
	db *DB
}

// NewIngestReportRepository constructs an IngestReportRepository.
func NewIngestReportRepository(db *DB) *IngestReportRepository {
	return &IngestReportRepository{db: db}
}

var _ ingestreport.Repository = (*IngestReportRepository)(nil)

const ingestReportColumns = `
	id, tenant_id, sensor_id, report_id, command_id, scan_zone_id, state,
	media_type, sensor_type, user_agent, header_digest, header, tool_name,
	implicit_commit, segment_count, segments_received, assets_received, findings_received, committed_at,
	COALESCE(integrity, ''), content_sha256,
	segment_outcomes, touched_asset_ids, auto_resolved, auto_resolve,
	expires_at, received_at, updated_at, command_lease_epoch, late_command_id, late_lease_epoch, failed_at`

// Create inserts a report; ErrExists on (tenant, sensor, report_id) conflict.
func (r *IngestReportRepository) Create(ctx context.Context, rep *ingestreport.Report) error {
	header := rep.Header
	if len(header) == 0 {
		header = []byte("{}")
	}
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO ingest_reports (
			id, tenant_id, sensor_id, report_id, command_id, scan_zone_id, state,
			media_type, sensor_type, user_agent, header_digest, header, tool_name,
			implicit_commit, expires_at, received_at, updated_at, command_lease_epoch,
			late_command_id, late_lease_epoch
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16, $17, $18, $19)
		ON CONFLICT (tenant_id, sensor_id, report_id) DO NOTHING`,
		rep.ID.String(), rep.TenantID.String(), rep.SensorID.String(), rep.ReportID,
		nullIDPtr(rep.CommandID), nullIDPtr(rep.ScanZoneID), string(rep.State),
		rep.MediaType, rep.SensorType, rep.UserAgent, rep.HeaderDigest, header, rep.ToolName,
		rep.ImplicitCommit, rep.ExpiresAt, rep.ReceivedAt, nullIntPtr(rep.CommandLeaseEpoch),
		nullIDPtr(rep.LateCommandID), nullIntPtr(rep.LateLeaseEpoch),
	)
	if err != nil {
		return fmt.Errorf("create ingest report: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ingestreport.ErrExists
	}
	return nil
}

// Get returns a report scoped to its tenant and sensor.
func (r *IngestReportRepository) Get(ctx context.Context, tenantID, sensorID shared.ID, reportID string) (*ingestreport.Report, error) {
	row := r.db.QueryRowContext(ctx, `SELECT `+ingestReportColumns+`
		FROM ingest_reports WHERE tenant_id = $1 AND sensor_id = $2 AND report_id = $3`,
		tenantID.String(), sensorID.String(), reportID)
	return scanIngestReport(row)
}

// GetByID returns a report by primary key.
func (r *IngestReportRepository) GetByID(ctx context.Context, id shared.ID) (*ingestreport.Report, error) {
	row := r.db.QueryRowContext(ctx, `SELECT `+ingestReportColumns+`
		FROM ingest_reports WHERE id = $1`, id.String())
	return scanIngestReport(row)
}

// CountOpen counts a sensor's uncommitted, unexpired reports.
func (r *IngestReportRepository) CountOpen(ctx context.Context, sensorID shared.ID, now time.Time) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM ingest_reports
		WHERE sensor_id = $1 AND state = 'receiving' AND committed_at IS NULL AND expires_at > $2`,
		sensorID.String(), now).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count open ingest reports: %w", err)
	}
	return n, nil
}

// ReserveSegment counts a segment and its items, refusing past the limits and
// on a report that is no longer receiving (committed, expired or failed): the
// caller's earlier read of the report may be stale, and a segment stored after
// the commit would never be part of the verified set. A false answer is
// either "too large" or "closed"; the caller re-reads the report to tell.
func (r *IngestReportRepository) ReserveSegment(ctx context.Context, id shared.ID, assets, findings, maxAssets, maxFindings int, expiresAt time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE ingest_reports
		SET segments_received = segments_received + 1,
			assets_received = assets_received + $2,
			findings_received = findings_received + $3,
			expires_at = GREATEST(expires_at, $6), updated_at = NOW()
		WHERE id = $1
		  AND state = 'receiving' AND committed_at IS NULL
		  AND assets_received + $2 <= $4
		  AND findings_received + $3 <= $5`,
		id.String(), assets, findings, maxAssets, maxFindings, expiresAt)
	if err != nil {
		return false, fmt.Errorf("reserve ingest report segment: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ReleaseSegment undoes a reservation.
func (r *IngestReportRepository) ReleaseSegment(ctx context.Context, id shared.ID, assets, findings int) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE ingest_reports
		SET segments_received = GREATEST(segments_received - 1, 0),
			assets_received = GREATEST(assets_received - $2, 0),
			findings_received = GREATEST(findings_received - $3, 0),
			updated_at = NOW()
		WHERE id = $1`, id.String(), assets, findings)
	if err != nil {
		return fmt.Errorf("release ingest report segment: %w", err)
	}
	return nil
}

// Abandon marks an uncommitted, receiving report expired.
func (r *IngestReportRepository) Abandon(ctx context.Context, id shared.ID) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE ingest_reports SET state = 'expired', updated_at = NOW()
		WHERE id = $1 AND state = 'receiving' AND committed_at IS NULL`, id.String())
	if err != nil {
		return false, fmt.Errorf("abandon ingest report: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// Commit closes a receiving report. It succeeds only while the number of
// reserved segments equals the committed segment count, so a segment reserved
// after the caller verified the segment set makes the commit fail (false)
// and the sensor retries against the fresh set.
func (r *IngestReportRepository) Commit(ctx context.Context, id shared.ID, c ingestreport.CommitFacts, at time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE ingest_reports
		SET committed_at = $2, segment_count = $3, implicit_commit = $4,
			integrity = $5, content_sha256 = $6,
			state = 'queued', updated_at = NOW()
		WHERE id = $1 AND committed_at IS NULL AND state = 'receiving'
		  AND segments_received = $3`,
		id.String(), at, c.SegmentCount, c.Implicit, c.Integrity, c.ContentSHA256)
	if err != nil {
		return false, fmt.Errorf("commit ingest report: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// RecordSegmentOutcome stores a segment's outcome under its number (replacing
// a previous attempt's) and unions the touched asset ids.
func (r *IngestReportRepository) RecordSegmentOutcome(ctx context.Context, id shared.ID, seq int, o ingestreport.SegmentOutcome, touched []shared.ID) error {
	outcome, err := json.Marshal(o)
	if err != nil {
		return fmt.Errorf("marshal segment outcome: %w", err)
	}
	ids := make([]string, 0, len(touched))
	for _, t := range touched {
		ids = append(ids, t.String())
	}
	_, err = r.db.ExecContext(ctx, `
		UPDATE ingest_reports
		SET segment_outcomes = jsonb_set(segment_outcomes, ARRAY[$2::text], $3::jsonb, true),
			touched_asset_ids = ARRAY(
				SELECT DISTINCT u FROM unnest(touched_asset_ids || $4::uuid[]) AS u
			),
			updated_at = NOW()
		WHERE id = $1`,
		id.String(), ingestreport.OutcomeKey(seq), outcome, pq.Array(ids))
	if err != nil {
		return fmt.Errorf("record segment outcome: %w", err)
	}
	return nil
}

// ClaimFinalize moves a committed report with an outcome for every segment
// to processing. Exactly one caller wins.
func (r *IngestReportRepository) ClaimFinalize(ctx context.Context, id shared.ID) (*ingestreport.Report, bool, error) {
	row := r.db.QueryRowContext(ctx, `
		UPDATE ingest_reports
		SET state = 'processing', updated_at = NOW()
		WHERE id = $1
		  AND committed_at IS NOT NULL
		  AND state = 'queued'
		  AND (SELECT COUNT(*) FROM jsonb_object_keys(segment_outcomes) AS k
		       WHERE k ~ '^[0-9]{1,9}$' AND k::int < segment_count) >= segment_count
		RETURNING `+ingestReportColumns, id.String())
	rep, err := scanIngestReport(row)
	if errors.Is(err, ingestreport.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return rep, true, nil
}

// Finish records the final state and the auto-resolve outcome.
func (r *IngestReportRepository) Finish(ctx context.Context, id shared.ID, state ingestreport.State, autoResolved int, autoResolve string) error {
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE ingest_reports
			SET state = $2, auto_resolved = $3, auto_resolve = NULLIF($4, ''), updated_at = NOW()
			WHERE id = $1`, id.String(), string(state), autoResolved, autoResolve)
		if err != nil {
			return err
		}
		// The audit entry of a late report, with its end.
		return enqueueContextJobsTx(ctx, tx, res)
	})
	if err != nil {
		return fmt.Errorf("finish ingest report: %w", err)
	}
	return nil
}

// runAgainDelays is when the server runs a failed report again by itself,
// counted from its first failure. After the last one it waits for a person.
const runAgainDelays = `ARRAY[interval '1 hour', interval '6 hours', interval '24 hours']`

// reportFailedSetSQL is what an UPDATE of report $1 (ir) sets to fail it for
// reason $2 by version $3, with the server's next attempt while the report is
// kept (reportKeptSQL). at is when it failed; the first failure keeps its
// time: what is kept and planned counts from there.
func reportFailedSetSQL(at string) string {
	return `state = 'failed', updated_at = NOW(),
		failed_at = COALESCE(failed_at, ` + at + `), fail_reason = $2,
		redrive_at = CASE WHEN $2 = 'not_saved' AND redrive_count < 3 AND ` + reportKeptSQL("COALESCE(failed_at, "+at+")", "NOW()") + ` THEN
			GREATEST(COALESCE(failed_at, ` + at + `) + (` + runAgainDelays + `)[redrive_count + 1], NOW() + interval '1 hour') END,
		tried_versions = CASE WHEN $3 = ANY(tried_versions) THEN tried_versions ELSE array_append(tried_versions, $3::text) END`
}

// failedKeptSinceSQL is when the 30 days a failed report is kept start: its
// first failure. A report left behind by a stopped server (FailStranded) failed
// when it last changed, which nobody was told; it is kept from when it was
// marked, so its data never goes with the look that finds it.
const failedKeptSinceSQL = `COALESCE(stranded_at, failed_at, updated_at)`

// reportKeptSQL says whether a report that first failed at failedAt is within
// its 30 days at now (ingestreport.Retention): from then on the server does not
// run it again by itself.
func reportKeptSQL(failedAt, now string) string {
	return fmt.Sprintf(`%s >= %s - interval '%d seconds'`, failedAt, now, int64(ingestreport.Retention/time.Second))
}

// MarkFailed marks a report failed unless it already finished, and counts it
// on its step run. A dead job is told only once, and a step may wait for this
// report, so an error while counting never keeps the report from being failed:
// it is logged, and the next report of the step that fails counts this one too.
func (r *IngestReportRepository) MarkFailed(ctx context.Context, id shared.ID, f ingestreport.Failure) error {
	update := `UPDATE ingest_reports ir SET ` + reportFailedSetSQL("NOW()") + `
		WHERE id = $1 AND state NOT IN ('completed', 'expired', 'failed')`
	args := []any{id.String(), string(f.Reason), f.Version}
	_, countErr := r.changeAndCount(ctx, id, 1, nil, update, args...)
	if countErr == nil {
		return nil
	}
	if _, err := r.db.ExecContext(ctx, update, args...); err != nil {
		return fmt.Errorf("mark ingest report failed: %w", errors.Join(err, countErr))
	}
	slog.ErrorContext(ctx, "ingest: a failed report is not counted on its step", "report_ref", id.String(), "error", countErr)
	return nil
}

// stepCountLockTimeout bounds the wait for the step run a report is counted on.
const stepCountLockTimeout = 5 * time.Second

// changeAndCount changes the state of one report and moves the number of
// reports that could not be saved on its step run (reports_not_saved) by delta,
// in one transaction. The step run is locked before it is counted, so two
// reports of it that change together are both counted. The number is never
// below the failed reports still stored (they include those that failed before
// they were counted), and it keeps those already cleaned up. A report without
// a step run, or one that did not change, counts nothing. then, when set, runs
// in the same transaction once the report changed. It returns whether it did.
//
// Lock order: the report, then its step run, as when a command is deleted (its
// foreign keys clear the report's reference, then the step's). Nothing locks a
// step run before one of its reports.
func (r *IngestReportRepository) changeAndCount(ctx context.Context, id shared.ID, delta int, then func(*sql.Tx) error,
	update string, args ...any,
) (bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, update, args...)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	if then != nil {
		if err := then(tx); err != nil {
			return false, err
		}
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`SET LOCAL lock_timeout = %d`, stepCountLockTimeout.Milliseconds())); err != nil {
		return false, err
	}
	var step, tenant string
	err = tx.QueryRowContext(ctx, `
		SELECT s.id, pr.tenant_id
		FROM ingest_reports ir
		JOIN commands c ON c.id = ir.command_id AND c.tenant_id = ir.tenant_id
		JOIN scan_run_steps s ON s.id = c.scan_run_step_id
		JOIN scan_runs pr ON pr.id = s.scan_run_id AND pr.tenant_id = ir.tenant_id
		WHERE ir.id = $1
		FOR NO KEY UPDATE OF s`, id.String()).Scan(&step, &tenant)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.Commit()
		return err == nil, err
	}
	if err != nil {
		return false, fmt.Errorf("lock the report's step: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE scan_run_steps SET reports_not_saved = GREATEST(reports_not_saved + $3, (
			SELECT count(*) FROM commands c
			JOIN ingest_reports ir ON ir.command_id = c.id AND ir.tenant_id = c.tenant_id
			WHERE c.scan_run_step_id = $1 AND c.tenant_id = $2 AND ir.state = 'failed'))
		WHERE id = $1`, step, tenant, delta); err != nil {
		return false, fmt.Errorf("count the step's reports not saved: %w", err)
	}
	err = tx.Commit()
	return err == nil, err
}

// ExpireStale marks uncommitted reports past their expiry expired.
func (r *IngestReportRepository) ExpireStale(ctx context.Context, now time.Time) (int, error) {
	res, err := execWithTimeout(ctx, r.db.DB, timeoutBatch, `
		UPDATE ingest_reports SET state = 'expired', updated_at = NOW()
		WHERE state = 'receiving' AND committed_at IS NULL AND expires_at < $1`, now)
	if err != nil {
		return 0, fmt.Errorf("expire ingest reports: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// PurgeStaging bounds what reports that will never be applied keep
// (RFC-026 staging): it empties the segment payloads of expired reports
// (expired by their window or abandoned by the sensor: nothing reads them
// again), and deletes, at most batch rows each, the reports that expired or
// failed before before (failedKeptSinceSQL; their jobs cascade) and the finished jobs
// without a report last changed before it. Completed reports are kept: coverage and CI
// coverage read them.
func (r *IngestReportRepository) PurgeStaging(ctx context.Context, before time.Time, batch int) (ingestreport.StagingPurge, error) {
	var out ingestreport.StagingPurge
	res, err := r.db.ExecContext(ctx, `
		UPDATE ingest_jobs j SET payload = ''::bytea, updated_at = NOW()
		WHERE j.id IN (
			SELECT j2.id FROM ingest_jobs j2
			JOIN ingest_reports ir ON ir.id = j2.ingest_report_id
			WHERE ir.state = 'expired' AND octet_length(j2.payload) > 0
			LIMIT $1)`, batch)
	if err != nil {
		return out, fmt.Errorf("clear expired report payloads: %w", err)
	}
	n, _ := res.RowsAffected()
	out.PayloadsCleared = int(n)

	res, err = r.db.ExecContext(ctx, `
		DELETE FROM ingest_reports WHERE id IN (
			SELECT id FROM ingest_reports
			WHERE (state = 'expired' AND updated_at < $1)
				OR (state = 'failed' AND `+failedKeptSinceSQL+` < $1)
			LIMIT $2)`, before, batch)
	if err != nil {
		return out, fmt.Errorf("delete stale ingest reports: %w", err)
	}
	n, _ = res.RowsAffected()
	out.ReportsDeleted = int(n)

	res, err = r.db.ExecContext(ctx, `
		DELETE FROM ingest_jobs WHERE id IN (
			SELECT id FROM ingest_jobs
			WHERE ingest_report_id IS NULL AND status IN ('completed', 'dead') AND updated_at < $1
			LIMIT $2)`, before, batch)
	if err != nil {
		return out, fmt.Errorf("delete finished ingest jobs: %w", err)
	}
	n, _ = res.RowsAffected()
	out.JobsDeleted = int(n)
	return out, nil
}

func scanIngestReport(row rowScanner) (*ingestreport.Report, error) {
	var (
		rep                ingestreport.Report
		id, tenant, sensor string
		reportID           string
		commandID, zoneID  sql.NullString
		state              string
		header, outcomes   []byte
		segmentCount       sql.NullInt64
		committedAt        sql.NullTime
		touched            []string
		autoResolve        sql.NullString
		leaseEpoch         sql.NullInt64
		lateCommandID      sql.NullString
		lateEpoch          sql.NullInt64
		failedAt           sql.NullTime
	)
	err := row.Scan(
		&id, &tenant, &sensor, &reportID, &commandID, &zoneID, &state,
		&rep.MediaType, &rep.SensorType, &rep.UserAgent, &rep.HeaderDigest, &header, &rep.ToolName,
		&rep.ImplicitCommit, &segmentCount, &rep.SegmentsReceived, &rep.AssetsReceived, &rep.FindingsReceived, &committedAt,
		&rep.Integrity, &rep.ContentSHA256,
		&outcomes, pq.Array(&touched), &rep.AutoResolved, &autoResolve,
		&rep.ExpiresAt, &rep.ReceivedAt, &rep.UpdatedAt, &leaseEpoch, &lateCommandID, &lateEpoch,
		&failedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ingestreport.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scan ingest report: %w", err)
	}
	if rep.ID, err = shared.IDFromString(id); err != nil {
		return nil, fmt.Errorf("parse ingest report id: %w", err)
	}
	if rep.TenantID, err = shared.IDFromString(tenant); err != nil {
		return nil, fmt.Errorf("parse ingest report tenant: %w", err)
	}
	if rep.SensorID, err = shared.IDFromString(sensor); err != nil {
		return nil, fmt.Errorf("parse ingest report sensor: %w", err)
	}
	rep.ReportID = reportID
	rep.CommandID = parseNullID(commandID)
	rep.ScanZoneID = parseNullID(zoneID)
	if leaseEpoch.Valid {
		e := int(leaseEpoch.Int64)
		rep.CommandLeaseEpoch = &e
	}
	rep.LateCommandID = parseNullID(lateCommandID)
	if lateEpoch.Valid {
		e := int(lateEpoch.Int64)
		rep.LateLeaseEpoch = &e
	}
	rep.State = protov2.ReportState(state)
	rep.Header = header
	if segmentCount.Valid {
		n := int(segmentCount.Int64)
		rep.SegmentCount = &n
	}
	if committedAt.Valid {
		t := committedAt.Time
		rep.CommittedAt = &t
	}
	if failedAt.Valid {
		t := failedAt.Time
		rep.FailedAt = &t
	}
	raw := map[string]ingestreport.SegmentOutcome{}
	if len(outcomes) > 0 {
		if err := json.Unmarshal(outcomes, &raw); err != nil {
			return nil, fmt.Errorf("parse segment outcomes: %w", err)
		}
	}
	if rep.Outcomes, err = ingestreport.ParseOutcomes(raw); err != nil {
		return nil, err
	}
	rep.TouchedAssetIDs = make([]shared.ID, 0, len(touched))
	for _, t := range touched {
		tid, err := shared.IDFromString(t)
		if err != nil {
			return nil, fmt.Errorf("parse touched asset id: %w", err)
		}
		rep.TouchedAssetIDs = append(rep.TouchedAssetIDs, tid)
	}
	rep.AutoResolve = autoResolve.String
	return &rep, nil
}

// TouchedAssetsByCommand lists the live assets of the tenant that the
// completed reports of one command wrote (each once). Tenant-scoped on the
// reports and the assets.
func (r *IngestReportRepository) TouchedAssetsByCommand(ctx context.Context, tenantID, commandID shared.ID) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT a.id
		FROM ingest_reports ir
		CROSS JOIN LATERAL unnest(ir.touched_asset_ids) AS t(asset_id)
		JOIN assets a ON a.id = t.asset_id AND a.tenant_id = ir.tenant_id AND a.deleted_at IS NULL
		WHERE ir.tenant_id = $1 AND ir.command_id = $2 AND ir.state = 'completed'`,
		tenantID.String(), commandID.String())
	if err != nil {
		return nil, fmt.Errorf("list assets the command's reports wrote: %w", err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if parsed, err := shared.IDFromString(id); err == nil {
			out = append(out, parsed)
		}
	}
	return out, rows.Err()
}
