package openworkrecountcmd

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Report is what one organization's recount did, or would do.
type Report struct {
	TenantID string
	// Days are the stored days before today whose work is not known.
	Days int
	// Filled days got (or would get) their work.
	Filled int
	// Mismatched days: the total recounted from history differs from the
	// stored one. The work is still stored when it fits in the stored total.
	Mismatched int
	// Blank days stay unknown: older than the finding history, or the
	// recounted work is larger than the stored total.
	Blank int
	// OlderRule days were counted before held, compliance and private program
	// findings were left out, so their informational part includes those.
	OlderRule int
}

// notPrivate leaves out the facts of private program assets, as every figure does.
const notPrivate = `NOT EXISTS (SELECT 1 FROM assets pa WHERE pa.tenant_id = $1 AND pa.id = s.asset_id AND pa.program_only)`

// recountSQL recounts, per stored day, the open findings at the end of that
// day: open now minus the net change of every later day. Severity and priority
// are the finding's current ones. It answers the counts of Report; write is ""
// or one more CTE that stores the rows of fits, and the counts read the rows as
// they were before it.
func recountSQL(write string) string {
	work := vulnerability.WorkSQL("s.severity", "s.priority_class")
	return `
	WITH days AS (
		SELECT snapshot_date AS day, findings_open, open_rule
		FROM risk_snapshots
		WHERE tenant_id = $1 AND findings_open_work IS NULL
		  AND snapshot_date < (now() AT TIME ZONE 'UTC')::date
	), now_open AS (
		SELECT COALESCE(sum(s.finding_count), 0) AS total,
		       COALESCE(sum(s.finding_count) FILTER (WHERE ` + work + `), 0) AS work
		FROM dash_asset_state s
		WHERE s.tenant_id = $1 AND s.lens = 'open' AND ` + notPrivate + `
	), flows AS (
		SELECT s.day, sum(s.net_open_delta) AS total,
		       COALESCE(sum(s.net_open_delta) FILTER (WHERE ` + work + `), 0) AS work
		FROM dash_asset_day s
		WHERE s.tenant_id = $1 AND s.day > (SELECT min(day) FROM days) AND ` + notPrivate + `
		GROUP BY s.day
	), calc AS (
		SELECT d.day, d.findings_open, d.open_rule, d.day >= dash_history_start() AS known,
		       n.total - COALESCE((SELECT sum(f.total) FROM flows f WHERE f.day > d.day), 0) AS total,
		       n.work - COALESCE((SELECT sum(f.work) FROM flows f WHERE f.day > d.day), 0) AS work
		FROM days d CROSS JOIN now_open n
	), fits AS (
		SELECT calc.*, known AND work BETWEEN 0 AND findings_open AS ok FROM calc
	)` + write + `
	SELECT count(*), count(*) FILTER (WHERE ok), count(*) FILTER (WHERE known AND total <> findings_open),
	       count(*) FILTER (WHERE NOT ok), count(*) FILTER (WHERE open_rule IS NULL)
	FROM fits`
}

// Recount fills findings_open_work of one organization's stored days from its
// finding history, marking each with run. Without apply it only reports. The
// stored open counts are never written.
func Recount(ctx context.Context, db *sql.DB, tenant shared.ID, apply bool, run time.Time) (Report, error) {
	write, args := "", []any{tenant.String()}
	if apply {
		write = `, written AS (
		UPDATE risk_snapshots r SET findings_open_work = f.work, work_recounted_at = $2
		FROM fits f
		WHERE r.tenant_id = $1 AND r.snapshot_date = f.day AND r.findings_open_work IS NULL AND f.ok
	)`
		args = append(args, run)
	}
	rep := Report{TenantID: tenant.String()}
	if err := db.QueryRowContext(ctx, recountSQL(write), args...).Scan(&rep.Days, &rep.Filled, &rep.Mismatched, &rep.Blank, &rep.OlderRule); err != nil {
		return rep, fmt.Errorf("recount open work: %w", err)
	}
	return rep, nil
}

// Undo empties what the run wrote for one organization and returns the number
// of days. Without apply it only counts them.
func Undo(ctx context.Context, db *sql.DB, tenant shared.ID, run time.Time, apply bool) (int, error) {
	if !apply {
		var n int
		err := db.QueryRowContext(ctx, `SELECT count(*) FROM risk_snapshots WHERE tenant_id = $1 AND work_recounted_at = $2`, tenant.String(), run).Scan(&n)
		if err != nil {
			return 0, fmt.Errorf("count the run's days: %w", err)
		}
		return n, nil
	}
	res, err := db.ExecContext(ctx, `UPDATE risk_snapshots SET findings_open_work = NULL, work_recounted_at = NULL
		WHERE tenant_id = $1 AND work_recounted_at = $2`, tenant.String(), run)
	if err != nil {
		return 0, fmt.Errorf("undo the recount: %w", err)
	}
	n, err := res.RowsAffected()
	return int(n), err
}
