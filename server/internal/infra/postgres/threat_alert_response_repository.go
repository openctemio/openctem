package postgres

// Threat alert responses (docs/architecture/emerging-threat-alerts.md,
// "Start response"). Every query filters on tenant_id except DueAutoJoins,
// the background pass over all organizations, which returns the tenant of
// each row for the scoped calls that follow.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
)

// ThreatAlertResponseRepository implements threatalert.ResponseStore.
type ThreatAlertResponseRepository struct {
	db *DB
}

// NewThreatAlertResponseRepository creates the repository.
func NewThreatAlertResponseRepository(db *DB) *ThreatAlertResponseRepository {
	return &ThreatAlertResponseRepository{db: db}
}

var _ threatalert.ResponseStore = (*ThreatAlertResponseRepository)(nil)

const responseCols = `tenant_id, alert_id, state, mode, campaign_id, action_id, first_task_id, due_at, auto_join, created_by, created_at`

func scanResponse(row interface{ Scan(...any) error }) (*threatalert.Response, error) {
	var (
		r                              threatalert.Response
		mode                           string
		campaign, action, task, author sql.NullString
		due                            sql.NullTime
	)
	if err := row.Scan(&r.TenantID, &r.AlertID, &r.State, &mode, &campaign, &action, &task, &due, &r.AutoJoin, &author, &r.CreatedAt); err != nil {
		return nil, err
	}
	r.Mode = threatalert.ResponseMode(mode)
	r.CampaignID, r.ActionID, r.FirstTaskID, r.CreatedBy = rtNullID(campaign), rtNullID(action), rtNullID(task), rtNullID(author)
	r.DueAt = rtTimePtr(due)
	return &r, nil
}

// GetResponse (see threatalert.ResponseStore).
func (r *ThreatAlertResponseRepository) GetResponse(ctx context.Context, tenantID, alertID shared.ID) (*threatalert.Response, error) {
	resp, err := scanResponse(r.db.QueryRowContext(ctx, `SELECT `+responseCols+` FROM threat_alert_responses
		WHERE tenant_id = $1 AND alert_id = $2`, tenantID.String(), alertID.String()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, threatalert.ErrResponseNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get threat alert response: %w", err)
	}
	return resp, nil
}

// ClaimResponse (see threatalert.ResponseStore). One statement: two
// concurrent starts cannot both claim the alert.
func (r *ThreatAlertResponseRepository) ClaimResponse(ctx context.Context, tenantID, alertID shared.ID, actor *shared.ID, staleBefore time.Time) (bool, error) {
	var got string
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO threat_alert_responses (tenant_id, alert_id, state, created_by)
		VALUES ($1, $2, 'starting', $3)
		ON CONFLICT (tenant_id, alert_id) DO UPDATE SET
			state = 'starting', mode = '', campaign_id = NULL, action_id = NULL, first_task_id = NULL,
			due_at = NULL, auto_join = false, created_by = EXCLUDED.created_by,
			created_at = now(), updated_at = now(), last_joined_at = NULL
		WHERE (threat_alert_responses.state = 'starting' AND threat_alert_responses.updated_at < $4)
		   OR (threat_alert_responses.state = 'done' AND (
		         (threat_alert_responses.mode = 'campaign' AND threat_alert_responses.campaign_id IS NULL)
		      OR (threat_alert_responses.mode = 'task' AND threat_alert_responses.first_task_id IS NULL)
		      OR threat_alert_responses.mode = ''))
		RETURNING alert_id`, tenantID.String(), alertID.String(), idArg(actor), staleBefore).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("claim threat alert response: %w", err)
	}
	return true, nil
}

// CompleteResponse (see threatalert.ResponseStore).
func (r *ThreatAlertResponseRepository) CompleteResponse(ctx context.Context, resp threatalert.Response) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE threat_alert_responses SET state = 'done', mode = $3, campaign_id = $4, action_id = $5,
			first_task_id = $6, due_at = $7, auto_join = $8, updated_at = now()
		WHERE tenant_id = $1 AND alert_id = $2 AND state = 'starting'`,
		resp.TenantID.String(), resp.AlertID.String(), string(resp.Mode), idArg(resp.CampaignID), idArg(resp.ActionID),
		idArg(resp.FirstTaskID), timeArg(resp.DueAt), resp.AutoJoin)
	if err != nil {
		return fmt.Errorf("complete threat alert response: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: the response claim was lost", shared.ErrConflict)
	}
	return nil
}

// ReleaseResponse (see threatalert.ResponseStore).
func (r *ThreatAlertResponseRepository) ReleaseResponse(ctx context.Context, tenantID, alertID shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM threat_alert_responses
		WHERE tenant_id = $1 AND alert_id = $2 AND state = 'starting'`, tenantID.String(), alertID.String()); err != nil {
		return fmt.Errorf("release threat alert response: %w", err)
	}
	return nil
}

// ResponseFindings (see threatalert.ResponseStore). The owner is the
// asset's first primary group of this organization and its first primary
// user who is a member, the rule remediation suggestions use.
func (r *ThreatAlertResponseRepository) ResponseFindings(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, findingIDs []shared.ID) ([]threatalert.ResponseFinding, error) {
	if len(findingIDs) == 0 {
		return nil, nil
	}
	ids := make([]string, len(findingIDs))
	for i, id := range findingIDs {
		ids[i] = id.String()
	}
	visible, args := findingVisibleCond(ctx, "f", "$1", scope, []any{tenantID.String(), pq.Array(ids)})
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id, f.asset_id, COALESCE(a.name, ''), f.status, COALESCE(f.priority_class, ''), f.sla_deadline,
		       f.source = 'pentest', og.group_id, COALESCE(og.name, ''), ou.user_id, COALESCE(ou.name, '')
		FROM findings f
		LEFT JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id
		LEFT JOIN LATERAL (
			SELECT ao.group_id, g.name FROM asset_owners ao
			JOIN groups g ON g.id = ao.group_id AND g.tenant_id = f.tenant_id
			WHERE ao.asset_id = a.id AND ao.ownership_type = 'primary' AND ao.group_id IS NOT NULL
			ORDER BY ao.assigned_at, ao.id LIMIT 1) og ON true
		LEFT JOIN LATERAL (
			SELECT ao.user_id, COALESCE(NULLIF(u.name, ''), u.email) AS name FROM asset_owners ao
			JOIN users u ON u.id = ao.user_id
			JOIN tenant_members tm ON tm.user_id = ao.user_id AND tm.tenant_id = f.tenant_id
			WHERE ao.asset_id = a.id AND ao.ownership_type = 'primary' AND ao.user_id IS NOT NULL
			ORDER BY ao.assigned_at, ao.id LIMIT 1) ou ON true
		WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[]) AND `+visible+`
		ORDER BY f.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("read response findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]threatalert.ResponseFinding, 0, len(findingIDs))
	for rows.Next() {
		var (
			f                  threatalert.ResponseFinding
			asset, group, user sql.NullString
			sla                sql.NullTime
		)
		if err := rows.Scan(&f.FindingID, &asset, &f.AssetName, &f.Status, &f.PriorityClass, &sla, &f.Pentest,
			&group, &f.OwnerGroupName, &user, &f.OwnerUserName); err != nil {
			return nil, fmt.Errorf("read response findings: %w", err)
		}
		f.AssetID, f.OwnerGroupID, f.OwnerUserID, f.SLADeadline = rtNullID(asset), rtNullID(group), rtNullID(user), rtTimePtr(sla)
		out = append(out, f)
	}
	return out, rows.Err()
}

// DueAutoJoins (see threatalert.ResponseStore).
func (r *ThreatAlertResponseRepository) DueAutoJoins(ctx context.Context, limit int) ([]threatalert.Response, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+responseCols+` FROM threat_alert_responses
		WHERE auto_join AND state = 'done' AND action_id IS NOT NULL
		ORDER BY last_joined_at NULLS FIRST LIMIT $1`, max(1, min(limit, 500)))
	if err != nil {
		return nil, fmt.Errorf("list response auto-joins: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []threatalert.Response
	for rows.Next() {
		resp, err := scanResponse(rows)
		if err != nil {
			return nil, fmt.Errorf("list response auto-joins: %w", err)
		}
		out = append(out, *resp)
	}
	return out, rows.Err()
}

// MarkJoined (see threatalert.ResponseStore).
func (r *ThreatAlertResponseRepository) MarkJoined(ctx context.Context, tenantID, alertID shared.ID, at time.Time) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE threat_alert_responses SET last_joined_at = $3
		WHERE tenant_id = $1 AND alert_id = $2`, tenantID.String(), alertID.String(), at); err != nil {
		return fmt.Errorf("mark response joined: %w", err)
	}
	return nil
}

// UnclaimedAlertFindings (see threatalert.ResponseStore).
func (r *ThreatAlertResponseRepository) UnclaimedAlertFindings(ctx context.Context, tenantID, alertID shared.ID, limit int) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT taa.finding_id FROM threat_alert_assets taa
		JOIN threat_alerts al ON al.tenant_id = taa.tenant_id AND al.id = taa.alert_id AND al.state IN `+openAlertStates+`
		JOIN findings f ON f.tenant_id = taa.tenant_id AND f.id = taa.finding_id
		WHERE taa.tenant_id = $1 AND taa.alert_id = $2 AND taa.finding_id IS NOT NULL
		  AND f.source <> 'pentest' AND NOT f.branch_only AND f.status <> ALL($3::text[])
		  AND NOT EXISTS (SELECT 1 FROM remediation_task_members m
		                  WHERE m.tenant_id = f.tenant_id AND m.finding_id = f.id AND m.left_at IS NULL AND m.role = 'primary')
		ORDER BY taa.finding_id
		LIMIT $4`, tenantID.String(), alertID.String(), closedStatusArray(), max(1, min(limit, threatalert.MaxResponseFindings)))
	if err != nil {
		return nil, fmt.Errorf("read unclaimed alert findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("read unclaimed alert findings: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// LiveResponseTasks (see threatalert.ResponseStore).
func (r *ThreatAlertResponseRepository) LiveResponseTasks(ctx context.Context, tenantID, actionID shared.ID) ([]threatalert.ResponseTask, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, assignee_user_id, assignee_group_id, campaign_id FROM remediation_tasks
		WHERE tenant_id = $1 AND action_id = $2 AND state IN ('open', 'in_progress')
		ORDER BY created_at, id LIMIT 500`, tenantID.String(), actionID.String())
	if err != nil {
		return nil, fmt.Errorf("read response tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []threatalert.ResponseTask
	for rows.Next() {
		var (
			t                     threatalert.ResponseTask
			user, group, campaign sql.NullString
		)
		if err := rows.Scan(&t.ID, &user, &group, &campaign); err != nil {
			return nil, fmt.Errorf("read response tasks: %w", err)
		}
		t.AssigneeUserID, t.AssigneeGroupID, t.CampaignID = rtNullID(user), rtNullID(group), rtNullID(campaign)
		out = append(out, t)
	}
	return out, rows.Err()
}
