package postgres

// Ticket noise reads (docs/architecture/dashboards.md, "Ticket noise"):
// organization-wide counts over the tenant's tracker links, computed when a
// dashboard snapshot is refreshed. Every statement is pinned to the tenant,
// and findings pass the dashboard's finding rules (findingWhere).

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// ticketIssues is one row per tracker issue (integration and key) of the
// tenant made since the window start (an own link, any state: an issue
// deleted later was still made), with findings: how many findings it
// carries. Only findings that pass the dashboard's finding rules count
// (findingWhere: the caller's data scope, the pentest member rule, no
// branch-only finding, none on a deleted or program-only asset): a finding
// issue counts its visible finding links, a task issue the task's visible
// current members. An issue with no visible finding is left out, so a hidden
// finding adds no issue and no size. b holds those rules over alias f; since
// is the bound window start.
func ticketIssues(b *whereBuilder, since string) string {
	// visible is computed once (one pass over the tenant's findings) and
	// probed by hash: per-link and per-member checks were three times
	// slower on a large tenant.
	return `
	WITH visible AS MATERIALIZED (
		SELECT f.id FROM findings f WHERE ` + b.sql() + `
	),
	linked AS (
		SELECT tl.integration_id, tl.external_key, tl.task_id, tl.finding_id, tl.created_at,
			tl.finding_id IS NOT NULL AND tl.finding_id IN (SELECT id FROM visible) AS seen
		FROM ticket_links tl
		WHERE tl.tenant_id = $1 AND tl.role = 'own' AND tl.created_at >= ` + since + `
		  AND (tl.task_id IS NOT NULL OR tl.finding_id IS NOT NULL)
	),
	grouped AS (
		SELECT l.integration_id, l.external_key,
			(array_agg(l.task_id ORDER BY l.created_at) FILTER (WHERE l.task_id IS NOT NULL))[1] AS task_id,
			(array_agg(l.finding_id ORDER BY l.created_at) FILTER (WHERE l.seen))[1] AS finding_id,
			COUNT(DISTINCT l.finding_id) FILTER (WHERE l.seen) AS finding_links
		FROM linked l
		GROUP BY l.integration_id, l.external_key
	),
	task_sizes AS (
		SELECT tm.task_id, COUNT(*) AS n
		FROM remediation_task_members tm
		JOIN visible v ON v.id = tm.finding_id
		WHERE tm.tenant_id = $1 AND tm.left_at IS NULL
		  AND tm.task_id IN (SELECT g.task_id FROM grouped g WHERE g.task_id IS NOT NULL)
		GROUP BY tm.task_id
	),
	issues AS (
		SELECT * FROM (
			SELECT g.*, CASE WHEN g.task_id IS NOT NULL THEN COALESCE(ts.n, 0) ELSE g.finding_links END AS findings
			FROM grouped g
			LEFT JOIN task_sizes ts ON ts.task_id = g.task_id
		) sized WHERE sized.findings > 0
	)`
}

// TicketsByTeam implements dashboard.FactReader. The team: the task's
// assignee group; for a finding, its earliest group routing, else the
// earliest primary, then secondary, group owner of its asset. Groups are the
// tenant's own.
func (r *DashboardWidgetRepository) TicketsByTeam(ctx context.Context, scope dashboard.ReadScope, from time.Time) ([]dashboard.TicketTeamRow, error) {
	b := findingWhere(scope)
	since := b.arg(from.UTC())
	//nolint:gosec // G202: fixed SQL (constant expressions), values bound
	q := ticketIssues(b, since) + `,
	owned AS (
		SELECT COALESCE(
			(SELECT rt.assignee_group_id FROM remediation_tasks rt WHERE rt.tenant_id = $1 AND rt.id = i.task_id),
			(SELECT fga.group_id FROM finding_group_assignments fga
				WHERE fga.tenant_id = $1 AND fga.finding_id = i.finding_id ORDER BY fga.assigned_at, fga.id LIMIT 1),
			(SELECT ao.group_id FROM findings fo
				JOIN asset_owners ao ON ao.asset_id = fo.asset_id AND ao.group_id IS NOT NULL AND ao.ownership_type IN ('primary', 'secondary')
				WHERE fo.tenant_id = $1 AND fo.id = i.finding_id
				ORDER BY ao.ownership_type, ao.assigned_at, ao.id LIMIT 1)
		) AS group_id
		FROM issues i
	)
	SELECT g.id::text, COALESCE(g.name, ''), COUNT(*)
	FROM owned o
	LEFT JOIN groups g ON g.id = o.group_id AND g.tenant_id = $1
	GROUP BY g.id, g.name`
	rows, cancel, err := r.query(ctx, q, b.args)
	if err != nil {
		return nil, fmt.Errorf("tickets by team: %w", err)
	}
	defer cancel()
	defer rows.Close()
	out := make([]dashboard.TicketTeamRow, 0)
	for rows.Next() {
		var id *string
		var row dashboard.TicketTeamRow
		if err := rows.Scan(&id, &row.Name, &row.Tickets); err != nil {
			return nil, fmt.Errorf("scan tickets by team: %w", err)
		}
		if id != nil {
			gid, err := shared.IDFromString(*id)
			if err != nil {
				return nil, fmt.Errorf("parse group id: %w", err)
			}
			row.GroupID = &gid
		} else {
			row.Name = ""
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// TicketNoise implements dashboard.FactReader.
func (r *DashboardWidgetRepository) TicketNoise(ctx context.Context, scope dashboard.ReadScope, from time.Time) (dashboard.TicketNoiseCounts, error) {
	var c dashboard.TicketNoiseCounts
	b := findingWhere(scope)
	since := b.arg(from.UTC())

	// Findings per issue: the visible finding links of the issue, or the
	// task's visible current members (ticketIssues).
	//nolint:gosec // G202: fixed SQL (constant expressions), values bound
	q := ticketIssues(b, since) + `,
	sizes AS (SELECT i.findings AS n FROM issues i)
	SELECT COUNT(*), COUNT(*) FILTER (WHERE n = 1), COUNT(*) FILTER (WHERE n BETWEEN 2 AND 4), COUNT(*) FILTER (WHERE n >= 5)
	FROM sizes`
	row, cancel := r.queryRow(ctx, q, b.args)
	err := row.Scan(&c.Tickets, &c.Findings1, &c.Findings2to4, &c.Findings5Plus)
	cancel()
	if err != nil {
		return c, fmt.Errorf("findings per ticket: %w", err)
	}

	// Out of step now: active own finding links whose issue state is known.
	closed := vulnerability.ClosedStatusSQL("f.status")
	nb := findingWhere(scope)
	//nolint:gosec // G202: fixed SQL (constant expressions), values bound
	q = `SELECT
			COUNT(*) FILTER (WHERE ` + closed + ` AND tl.external_status_category IN ('todo', 'in_progress')),
			COUNT(*) FILTER (WHERE NOT (` + closed + `) AND tl.external_status_category = 'done')
		FROM ticket_links tl
		JOIN findings f ON f.id = tl.finding_id AND f.tenant_id = tl.tenant_id
		WHERE tl.tenant_id = $1 AND tl.state = 'active' AND tl.role = 'own' AND ` + nb.sql()
	row, cancel = r.queryRow(ctx, q, nb.args)
	err = row.Scan(&c.ClosedFindingOpenIssue, &c.DoneIssueOpenFinding)
	cancel()
	if err != nil {
		return c, fmt.Errorf("tickets out of step: %w", err)
	}

	// Outcomes: findings in scope behind an own issue (linked directly or
	// through a task) closed or reopened in the window; reopened since,
	// false positive, duplicate.
	//nolint:gosec // G202: fixed SQL (constant expressions), values bound
	q = `WITH ticketed AS (
			SELECT tl.finding_id AS id FROM ticket_links tl
			WHERE tl.tenant_id = $1 AND tl.role = 'own' AND tl.finding_id IS NOT NULL
			UNION
			SELECT tm.finding_id FROM ticket_links tl
			JOIN remediation_task_members tm ON tm.tenant_id = tl.tenant_id AND tm.task_id = tl.task_id
			WHERE tl.tenant_id = $1 AND tl.role = 'own' AND tl.task_id IS NOT NULL
		)
		SELECT
			COUNT(*) FILTER (WHERE f.resolved_at >= ` + since + ` OR f.last_reopened_at >= ` + since + `),
			COUNT(*) FILTER (WHERE f.last_reopened_at >= ` + since + `),
			COUNT(*) FILTER (WHERE f.status = 'false_positive' AND f.resolved_at >= ` + since + `),
			COUNT(*) FILTER (WHERE f.status = 'duplicate' AND f.resolved_at >= ` + since + `)
		FROM findings f JOIN ticketed t ON t.id = f.id
		WHERE ` + b.sql() + ` AND (` + closed + ` OR f.last_reopened_at >= ` + since + `)`
	row, cancel = r.queryRow(ctx, q, b.args)
	err = row.Scan(&c.Closed, &c.Reopened, &c.FalsePositive, &c.Duplicate)
	cancel()
	if err != nil {
		return c, fmt.Errorf("ticket outcomes: %w", err)
	}
	return c, nil
}

// queryRow runs a one-row read within the widget query timeout. The caller
// scans the row, then calls the cancel function.
func (r *DashboardWidgetRepository) queryRow(ctx context.Context, q string, args []any) (*sql.Row, context.CancelFunc) {
	qctx, cancel := context.WithTimeout(ctx, widgetQueryTimeout)
	return r.db.QueryRowContext(qctx, q, args...), cancel
}
