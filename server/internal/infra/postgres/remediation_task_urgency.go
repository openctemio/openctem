package postgres

// The urgency order of the remediation list (docs/specs/remediation-list.md).
// A reader who sees every finding is answered from the columns the recompute
// keeps on the task; anyone else from the findings they may see, so a hidden
// finding changes neither the place of a row nor the reason it states. A task
// holding a finding of an out-of-scope asset is read live for everyone: such a
// finding does not make it urgent, and the flag moves without a recompute.

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// rankSQL is the rank of one finding "f" (remediation.Rank*).
var rankSQL = `CASE f.priority_class
	WHEN 'P0' THEN ` + strconv.Itoa(remediation.RankP0) + `
	WHEN 'P1' THEN ` + strconv.Itoa(remediation.RankP1) + `
	WHEN 'P2' THEN ` + strconv.Itoa(remediation.RankP2) + `
	WHEN 'P3' THEN ` + strconv.Itoa(remediation.RankP3) + `
	ELSE CASE WHEN f.severity IN ('critical', 'high') THEN ` + strconv.Itoa(remediation.RankUnclassifiedSevere) +
	` ELSE ` + strconv.Itoa(remediation.RankUnclassified) + ` END END`

// signalCols are the three urgency aggregates (rank, exploited, key in a
// public repository) over the findings "f" matching open, with the asset's
// repository row joined as "ar".
func signalCols(open string) string {
	return `COALESCE(MIN(` + rankSQL + `) FILTER (WHERE ` + open + `), ` + strconv.Itoa(remediation.RankNothingOpen) + `),
		COALESCE(bool_or(f.is_in_kev OR f.exploit_feed = '` + string(vulnerability.FeedExploitationActive) + `') FILTER (WHERE ` + open + `), false),
		COALESCE(bool_or(f.finding_type = '` + string(vulnerability.FindingTypeSecret) + `' AND ar.visibility = 'public') FILTER (WHERE ` + open + `), false)`
}

// liveSignalsSQL aggregates, per task, the signals of the open primary
// findings matching cond, without those on out-of-scope assets; $1 tenant,
// closed the parameter of the closed statuses.
func liveSignalsSQL(closed, cond string) string {
	return `SELECT tm.task_id, ` + signalCols("TRUE") + `, MIN(f.sla_deadline), COUNT(*)
		FROM remediation_task_members tm
		JOIN findings f ON f.id = tm.finding_id AND f.tenant_id = tm.tenant_id
		LEFT JOIN asset_repositories ar ON ar.asset_id = f.asset_id
		WHERE tm.tenant_id = $1 AND tm.left_at IS NULL AND tm.role = 'primary'
			AND f.status <> ALL(` + closed + `::text[]) AND NOT f.asset_out_of_scope AND ` + cond + `
		GROUP BY tm.task_id`
}

// urgencyQuery builds the ordered list statement of one page plus the first
// row of the next one.
func urgencyQuery(ctx context.Context, tenantID shared.ID, f remediation.TaskFilter, limit, offset int) (string, []any) {
	seen, where, args := taskListWhere(tenantID, f, pentestVisibilityCond(ctx, "sf", "$1"), taskClientCond(ctx))
	visible := pentestVisibilityCond(ctx, "f", "$1")

	// What the recompute stored.
	cols := struct{ rank, exploited, blocked, public, deadline, open string }{
		"t.top_priority", "t.exploited", "t.blocked", "t.public_repo", "t.deadline", "(t.member_count - t.closed_count)",
	}
	// The findings the reader may see are the ones "seen" holds.
	cond := sqlTrue
	if seen != "" {
		cond = "(f.id IN (SELECT sm.finding_id FROM seen sm)) IS TRUE"
	}
	args = append(args, closedStatusArray())
	closed := fmt.Sprintf("$%d", len(args))
	// The deadline the reader is shown: their findings', the task's own and
	// the campaign's.
	deadline := "CASE WHEN t.deadline_source = '" + string(remediation.DeadlineSourceCampaign) +
		"' THEN t.deadline ELSE LEAST(v.sla, t.manual_deadline) END"
	// What the reader's own findings say; a task where they have no open one
	// says nothing.
	live := struct{ rank, exploited, public, open string }{
		"COALESCE(v.rank, " + strconv.Itoa(remediation.RankNothingOpen) + ")",
		"COALESCE(v.exploited, false)", "COALESCE(v.public_repo, false)", "COALESCE(v.open, 0)",
	}
	var held, join string
	if f.Scope == nil {
		// Only the pentest rule and out-of-scope assets separate this reader
		// from the stored figures, so only the tasks holding such a finding
		// ("h") are read live.
		pentestOrOut := `SELECT pm.task_id FROM findings pf
			JOIN remediation_task_members pm ON pm.finding_id = pf.id AND pm.tenant_id = pf.tenant_id
			WHERE pf.tenant_id = $1 AND pf.asset_out_of_scope AND pm.left_at IS NULL`
		if visible != sqlTrue {
			pentestOrOut += ` UNION SELECT pm.task_id FROM findings pf
				JOIN remediation_task_members pm ON pm.finding_id = pf.id AND pm.tenant_id = pf.tenant_id
				WHERE pf.tenant_id = $1 AND pf.source = 'pentest' AND pm.left_at IS NULL`
		}
		cond += " AND tm.task_id = ANY(ARRAY(SELECT task_id FROM h))"
		held = "h (task_id) AS (" + pentestOrOut + ")"
		join = " LEFT JOIN (SELECT DISTINCT task_id FROM h) hd ON hd.task_id = t.id"
		pick := func(live, stored string) string {
			return "CASE WHEN hd.task_id IS NULL THEN " + stored + " ELSE " + live + " END"
		}
		cols.rank = pick(live.rank, cols.rank)
		cols.exploited = pick(live.exploited, cols.exploited)
		cols.public = pick(live.public, cols.public)
		cols.deadline = pick(deadline, cols.deadline)
		cols.open = pick(live.open, cols.open)
	} else {
		// Blocked is a fact of the whole task, so it is not read for a
		// reader who sees part of it.
		cols.rank, cols.exploited, cols.public, cols.open = live.rank, live.exploited, live.public, live.open
		cols.blocked = sqlFalse
		cols.deadline = deadline
	}
	with := withSQL(seen, held, "v (task_id, rank, exploited, public_repo, sla, open) AS ("+liveSignalsSQL(closed, cond)+")")
	join += " LEFT JOIN v ON v.task_id = t.id"
	return with + "SELECT " + taskSelectCols + ", " +
		cols.rank + " AS u_rank, " + cols.exploited + " AS u_exploited, " + cols.blocked + " AS u_blocked, " +
		cols.public + " AS u_public, " + cols.deadline + " AS u_deadline, " + cols.open + " AS u_open" +
		taskFrom + join + " WHERE " + where +
		" ORDER BY u_rank ASC NULLS LAST, u_exploited DESC, u_blocked ASC, u_public DESC," +
		" u_deadline ASC NULLS LAST, u_open DESC, t.id" +
		fmt.Sprintf(" LIMIT %d OFFSET %d", limit, offset), args
}

// listByUrgency reads one page in urgency order and, when asked, says why
// each row stands above the next one (the last row of the page against the
// first of the next).
func (r *RemediationTaskRepository) listByUrgency(ctx context.Context, tenantID shared.ID, f remediation.TaskFilter, page pagination.Pagination) ([]*remediation.Task, error) {
	q, args := urgencyQuery(ctx, tenantID, f, page.Limit()+1, page.Offset())
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list remediation tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var (
		out     []*remediation.Task
		signals []remediation.TaskSignals
	)
	for rows.Next() {
		var (
			rank     sql.NullInt64
			deadline sql.NullTime
			s        remediation.TaskSignals
		)
		t, err := scanTask(withExtra{sc: rows, extra: []any{&rank, &s.Exploited, &s.Blocked, &s.PublicRepo, &deadline, &s.Open}}.Scan)
		if err != nil {
			return nil, fmt.Errorf("scan remediation task: %w", err)
		}
		// A task the recompute has not reached yet has no rank.
		s.Rank = remediation.RankNothingOpen
		if rank.Valid {
			s.Rank = int(rank.Int64)
		}
		s.Deadline = rtTimePtr(deadline)
		out, signals = append(out, t), append(signals, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list remediation tasks: %w", err)
	}
	if f.WhyUrgent {
		if err := r.explainUrgency(ctx, tenantID, f.Scope, out, signals); err != nil {
			return nil, err
		}
	}
	if len(out) > page.Limit() {
		out = out[:page.Limit()]
	}
	if out == nil {
		out = []*remediation.Task{}
	}
	return out, nil
}

// explainUrgency sets WhyUrgent on each task from its signals and the next
// one's.
func (r *RemediationTaskRepository) explainUrgency(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, tasks []*remediation.Task, signals []remediation.TaskSignals) error {
	if len(tasks) < 2 {
		return nil
	}
	ids := make([]shared.ID, len(tasks))
	for i, t := range tasks {
		ids[i] = t.ID
	}
	args := []any{tenantID.String(), pq.Array(rtIDStrings(ids)), closedStatusArray(), string(asset.CriticalityCritical)}
	cond, args := taskViewScopeCond("f.asset_id", "f.id", scope, args)
	critical, err := r.taskIDs(ctx, `SELECT DISTINCT tm.task_id FROM remediation_task_members tm
		JOIN findings f ON f.id = tm.finding_id AND f.tenant_id = tm.tenant_id
		JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id
		WHERE tm.tenant_id = $1 AND tm.task_id = ANY($2::uuid[]) AND tm.left_at IS NULL AND tm.role = 'primary'
			AND f.status <> ALL($3::text[]) AND a.criticality = $4
			AND NOT f.asset_out_of_scope AND `+cond+` AND `+pentestVisibilityCond(ctx, "f", "$1"), args...)
	if err != nil {
		return fmt.Errorf("read critical tasks: %w", err)
	}
	isCritical := make(map[shared.ID]bool, len(critical))
	for _, id := range critical {
		isCritical[id] = true
	}
	for i, t := range tasks {
		signals[i].CriticalAsset = isCritical[t.ID]
	}
	now := time.Now()
	for i := range len(tasks) - 1 {
		tasks[i].WhyUrgent = remediation.WhyUrgent(signals[i], signals[i+1], now)
	}
	return nil
}
