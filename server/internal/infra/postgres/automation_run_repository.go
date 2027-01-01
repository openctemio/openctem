package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// AutomationRunRepository implements automation.RunRepository using PostgreSQL.
type AutomationRunRepository struct {
	db *DB
}

// NewAutomationRunRepository creates a new AutomationRunRepository.
func NewAutomationRunRepository(db *DB) *AutomationRunRepository {
	return &AutomationRunRepository{db: db}
}

// Create creates a new workflow run.
func (r *AutomationRunRepository) Create(ctx context.Context, run *automation.Run) error {
	triggerData, err := json.Marshal(run.TriggerData)
	if err != nil {
		return fmt.Errorf("failed to marshal trigger data: %w", err)
	}

	context, err := json.Marshal(run.Context)
	if err != nil {
		return fmt.Errorf("failed to marshal context: %w", err)
	}

	query := `
		INSERT INTO automation_runs (
			id, automation_id, tenant_id, trigger_type, trigger_data,
			status, error_message, context,
			total_nodes, completed_nodes, failed_nodes,
			started_at, completed_at, triggered_by, created_at,
			subject_id, mode, version_id
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
	`

	_, err = r.db.ExecContext(ctx, query,
		run.ID.String(),
		run.WorkflowID.String(),
		run.TenantID.String(),
		string(run.TriggerType),
		triggerData,
		string(run.Status),
		run.ErrorMessage,
		context,
		run.TotalNodes,
		run.CompletedNodes,
		run.FailedNodes,
		run.StartedAt,
		run.CompletedAt,
		nullID(run.TriggeredBy),
		run.CreatedAt,
		nullID(run.SubjectID),
		string(runModeOrLive(run.Mode)),
		nullID(run.VersionID),
	)

	if err != nil {
		return fmt.Errorf("failed to create workflow run: %w", err)
	}

	return nil
}

// GetByID retrieves a run by ID.
func (r *AutomationRunRepository) GetByID(ctx context.Context, id shared.ID) (*automation.Run, error) {
	query := r.selectQuery() + " WHERE id = $1"
	row := r.db.QueryRowContext(ctx, query, id.String())
	return r.scanRun(row)
}

// GetByTenantAndID retrieves a run by tenant and ID.
func (r *AutomationRunRepository) GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*automation.Run, error) {
	query := r.selectQuery() + " WHERE tenant_id = $1 AND id = $2"
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), id.String())
	return r.scanRun(row)
}

// List lists runs with filters and pagination.
func (r *AutomationRunRepository) List(ctx context.Context, filter automation.RunFilter, page pagination.Pagination) (pagination.Result[*automation.Run], error) {
	var result pagination.Result[*automation.Run]

	baseQuery := r.selectQuery()
	countQuery := "SELECT COUNT(*) FROM automation_runs"
	whereClause, args := r.buildWhereClause(ctx, filter)

	if whereClause != "" {
		baseQuery += " WHERE " + whereClause
		countQuery += " WHERE " + whereClause
	}

	// Get total count
	var total int64
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return result, fmt.Errorf("failed to count workflow runs: %w", err)
	}

	// Apply pagination
	offset := (page.Page - 1) * page.PerPage
	baseQuery += fmt.Sprintf(" ORDER BY created_at DESC LIMIT %d OFFSET %d", page.PerPage, offset)

	rows, err := r.db.QueryContext(ctx, baseQuery, args...)
	if err != nil {
		return result, fmt.Errorf("failed to list workflow runs: %w", err)
	}
	defer rows.Close()

	var runs []*automation.Run
	for rows.Next() {
		run, err := r.scanRunFromRows(rows)
		if err != nil {
			return result, err
		}
		runs = append(runs, run)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}

	return pagination.NewResult(runs, total, page), nil
}

// ListByWorkflowID lists runs for a specific workflow.
func (r *AutomationRunRepository) ListByWorkflowID(ctx context.Context, workflowID shared.ID, pageNum, perPage int) ([]*automation.Run, int64, error) {
	countQuery := "SELECT COUNT(*) FROM automation_runs WHERE automation_id = $1"
	var total int64
	if err := r.db.QueryRowContext(ctx, countQuery, workflowID.String()).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count runs: %w", err)
	}

	offset := (pageNum - 1) * perPage
	query := r.selectQuery() + " WHERE automation_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3"

	rows, err := r.db.QueryContext(ctx, query, workflowID.String(), perPage, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list runs: %w", err)
	}
	defer rows.Close()

	var runs []*automation.Run
	for rows.Next() {
		run, err := r.scanRunFromRows(rows)
		if err != nil {
			return nil, 0, err
		}
		runs = append(runs, run)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	return runs, total, nil
}

// Update updates a run.
func (r *AutomationRunRepository) Update(ctx context.Context, run *automation.Run) error {
	context, err := json.Marshal(run.Context)
	if err != nil {
		return fmt.Errorf("failed to marshal context: %w", err)
	}

	query := `
		UPDATE automation_runs
		SET status = $2, error_message = $3, context = $4,
		    total_nodes = $5, completed_nodes = $6, failed_nodes = $7,
		    started_at = $8, completed_at = $9, pause_reason = $10
		WHERE id = $1
		  AND status NOT IN ('completed', 'failed', 'canceled')
	`

	result, err := r.db.ExecContext(ctx, query,
		run.ID.String(),
		string(run.Status),
		run.ErrorMessage,
		context,
		run.TotalNodes,
		run.CompletedNodes,
		run.FailedNodes,
		run.StartedAt,
		run.CompletedAt,
		nullString(run.PauseReason),
	)

	if err != nil {
		return fmt.Errorf("failed to update workflow run: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		// A finished run never changes again: a cancel is not overwritten by
		// the executor finishing, and a finished run is not reopened.
		var exists bool
		if err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM automation_runs WHERE id = $1)`,
			run.ID.String()).Scan(&exists); err != nil {
			return fmt.Errorf("failed to check workflow run: %w", err)
		}
		if exists {
			return automation.ErrRunAlreadyFinished
		}
		return shared.ErrNotFound
	}

	return nil
}

// Delete deletes a run.
func (r *AutomationRunRepository) Delete(ctx context.Context, id shared.ID) error {
	query := "DELETE FROM automation_runs WHERE id = $1"
	result, err := r.db.ExecContext(ctx, query, id.String())
	if err != nil {
		return fmt.Errorf("failed to delete workflow run: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return shared.ErrNotFound
	}

	return nil
}

// GetWithNodeRuns retrieves a run with its node runs.
func (r *AutomationRunRepository) GetWithNodeRuns(ctx context.Context, id shared.ID) (*automation.Run, error) {
	run, err := r.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	// Load node runs
	query := `
		SELECT ` + automationRunStepColumns + `
		FROM automation_run_steps
		WHERE automation_run_id = $1
		ORDER BY created_at ASC
	`

	rows, err := r.db.QueryContext(ctx, query, id.String())
	if err != nil {
		return nil, fmt.Errorf("failed to load node runs: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		nodeRun, err := scanNodeRun(rows)
		if err != nil {
			return nil, err
		}
		run.NodeRuns = append(run.NodeRuns, nodeRun)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return run, nil
}

// GetActiveByWorkflowID retrieves active runs for a workflow.
func (r *AutomationRunRepository) GetActiveByWorkflowID(ctx context.Context, workflowID shared.ID) ([]*automation.Run, error) {
	query := r.selectQuery() + " WHERE automation_id = $1 AND status IN ('pending', 'running')"

	rows, err := r.db.QueryContext(ctx, query, workflowID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to get active runs: %w", err)
	}
	defer rows.Close()

	var runs []*automation.Run
	for rows.Next() {
		run, err := r.scanRunFromRows(rows)
		if err != nil {
			return nil, err
		}
		runs = append(runs, run)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return runs, nil
}

// CountActiveByWorkflowID counts active runs for a workflow.
func (r *AutomationRunRepository) CountActiveByWorkflowID(ctx context.Context, workflowID shared.ID) (int, error) {
	query := `SELECT COUNT(*) FROM automation_runs WHERE automation_id = $1 AND status IN ('pending', 'running')`
	var count int
	err := r.db.QueryRowContext(ctx, query, workflowID.String()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count active runs: %w", err)
	}
	return count, nil
}

// CountActiveByTenantID counts active runs for a tenant.
func (r *AutomationRunRepository) CountActiveByTenantID(ctx context.Context, tenantID shared.ID) (int, error) {
	query := `SELECT COUNT(*) FROM automation_runs WHERE tenant_id = $1 AND status IN ('pending', 'running')`
	var count int
	err := r.db.QueryRowContext(ctx, query, tenantID.String()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count active runs for tenant: %w", err)
	}
	return count, nil
}

// UpdateStats updates run statistics.
func (r *AutomationRunRepository) UpdateStats(ctx context.Context, id shared.ID, completed, failed int) error {
	query := `UPDATE automation_runs SET completed_nodes = $2, failed_nodes = $3 WHERE id = $1`
	_, err := r.db.ExecContext(ctx, query, id.String(), completed, failed)
	if err != nil {
		return fmt.Errorf("failed to update run stats: %w", err)
	}
	return nil
}

// UpdateStatus updates run status.
func (r *AutomationRunRepository) UpdateStatus(ctx context.Context, id shared.ID, status automation.RunStatus, errorMessage string) error {
	query := `UPDATE automation_runs SET status = $2, error_message = $3 WHERE id = $1`
	_, err := r.db.ExecContext(ctx, query, id.String(), string(status), errorMessage)
	if err != nil {
		return fmt.Errorf("failed to update run status: %w", err)
	}
	return nil
}

// CreateRunIfUnderLimit creates run when the automation and the tenant are
// under their limits, in one transaction that holds the workflow row lock,
// so concurrent triggers cannot both pass a check (TOCTOU):
//
//   - a run with the idempotency key of an existing run of the same
//     automation is not created: automation.ErrRunDuplicate;
//   - over maxActivePerWorkflow / maxActivePerTenant waiting or running
//     runs: MAX_CONCURRENT_RUNS;
//   - over automation.MaxRunsPerWorkflowPerHour / MaxRunsPerTenantPerHour runs
//     created in the last hour: automation.ErrCodeRunThrottled. The first
//     refusal of the window also records one failed "THROTTLED" run, so the
//     automation's history shows that events were dropped.
//
//nolint:cyclop // one transaction: lock, dedupe, two caps, two quotas, insert
func (r *AutomationRunRepository) CreateRunIfUnderLimit(ctx context.Context, run *automation.Run, maxActivePerWorkflow, maxActivePerTenant int) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Lock the workflow row (in the run's tenant) to serialize concurrent
	// triggers for the same workflow.
	var locked string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM automations WHERE id = $1 AND tenant_id = $2 FOR UPDATE`,
		run.WorkflowID.String(), run.TenantID.String()).Scan(&locked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return shared.ErrNotFound
		}
		return fmt.Errorf("failed to lock workflow: %w", err)
	}

	if run.IdempotencyKey != "" {
		var exists bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM automation_runs WHERE automation_id = $1 AND idempotency_key = $2)`,
			run.WorkflowID.String(), run.IdempotencyKey).Scan(&exists); err != nil {
			return fmt.Errorf("failed to check run idempotency: %w", err)
		}
		if exists {
			return automation.ErrRunDuplicate
		}
	}

	var wfActive, wfHour, tenantActive, tenantHour int
	if err := tx.QueryRowContext(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE automation_id = $1 AND status IN ('pending', 'running')),
			COUNT(*) FILTER (WHERE automation_id = $1 AND created_at > NOW() - $3::interval),
			COUNT(*) FILTER (WHERE status IN ('pending', 'running')),
			COUNT(*) FILTER (WHERE created_at > NOW() - $3::interval)
		FROM automation_runs
		WHERE tenant_id = $2 AND (status IN ('pending', 'running') OR created_at > NOW() - $3::interval)`,
		run.WorkflowID.String(), run.TenantID.String(), quotaWindow()).Scan(&wfActive, &wfHour, &tenantActive, &tenantHour); err != nil {
		return fmt.Errorf("failed to count runs: %w", err)
	}
	if wfActive >= maxActivePerWorkflow {
		return shared.NewDomainError("MAX_CONCURRENT_RUNS",
			fmt.Sprintf("maximum concurrent runs (%d) reached for this workflow", maxActivePerWorkflow), shared.ErrValidation)
	}
	if tenantActive >= maxActivePerTenant {
		return shared.NewDomainError("MAX_CONCURRENT_RUNS",
			fmt.Sprintf("maximum concurrent workflow runs (%d) reached for tenant", maxActivePerTenant), shared.ErrValidation)
	}
	var throttled string
	switch {
	case wfHour >= automation.MaxRunsPerWorkflowPerHour:
		throttled = fmt.Sprintf("this automation started %d runs in the last hour (limit %d); later events are dropped until the hour passes",
			wfHour, automation.MaxRunsPerWorkflowPerHour)
	case tenantHour >= automation.MaxRunsPerTenantPerHour:
		throttled = fmt.Sprintf("the organization started %d automation runs in the last hour (limit %d); later events are dropped until the hour passes",
			tenantHour, automation.MaxRunsPerTenantPerHour)
	}
	if throttled != "" {
		if err := r.recordThrottled(ctx, tx, run, throttled); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("failed to commit transaction: %w", err)
		}
		return automation.NewRunThrottledError(throttled)
	}

	if err := r.insertRun(ctx, tx, run); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}
	return nil
}

// quotaWindow is automation.RunQuotaWindow as a Postgres interval.
func quotaWindow() string {
	return fmt.Sprintf("%d seconds", int(automation.RunQuotaWindow.Seconds()))
}

// recordThrottled writes, once per automation per quota window, a failed run
// saying events were dropped (so throttling is visible in the run history,
// not only in logs).
func (r *AutomationRunRepository) recordThrottled(ctx context.Context, tx *sql.Tx, run *automation.Run, msg string) error {
	var recorded bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM automation_runs
		 WHERE automation_id = $1 AND status = 'failed' AND error_message LIKE $2
		   AND created_at > NOW() - $3::interval)`,
		run.WorkflowID.String(), automation.ThrottledRunPrefix+"%", quotaWindow()).Scan(&recorded); err != nil {
		return fmt.Errorf("failed to check throttled marker: %w", err)
	}
	if recorded {
		return nil
	}
	marker, err := automation.NewRun(run.WorkflowID, run.TenantID, run.TriggerType, map[string]any{"throttled": true})
	if err != nil {
		return err
	}
	marker.Fail(automation.ThrottledRunPrefix + msg)
	return r.insertRun(ctx, tx, marker)
}

// insertRun inserts run inside tx.
func (r *AutomationRunRepository) insertRun(ctx context.Context, tx *sql.Tx, run *automation.Run) error {
	triggerData, err := json.Marshal(run.TriggerData)
	if err != nil {
		return fmt.Errorf("failed to marshal trigger data: %w", err)
	}
	runContext, err := json.Marshal(run.Context)
	if err != nil {
		return fmt.Errorf("failed to marshal context: %w", err)
	}
	var idemKey any
	if run.IdempotencyKey != "" {
		idemKey = run.IdempotencyKey
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO automation_runs (
			id, automation_id, tenant_id, trigger_type, trigger_data,
			status, error_message, context,
			total_nodes, completed_nodes, failed_nodes,
			started_at, completed_at, triggered_by, created_at,
			subject_id, idempotency_key, mode, version_id
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)`,
		run.ID.String(),
		run.WorkflowID.String(),
		run.TenantID.String(),
		string(run.TriggerType),
		triggerData,
		string(run.Status),
		run.ErrorMessage,
		runContext,
		run.TotalNodes,
		run.CompletedNodes,
		run.FailedNodes,
		run.StartedAt,
		run.CompletedAt,
		nullID(run.TriggeredBy),
		run.CreatedAt,
		nullID(run.SubjectID),
		idemKey,
		string(runModeOrLive(run.Mode)),
		nullID(run.VersionID),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return automation.ErrRunDuplicate
		}
		return fmt.Errorf("failed to create workflow run: %w", err)
	}
	return nil
}

// runSubjectScopeSQL keeps runs (table alias runs) whose subject is a
// finding or an asset inside scope, or that have no subject. A finding
// subject also follows the pentest member-visibility rule (runFindingVisibleSQL).
// Placeholders start at first.
func runSubjectScopeSQL(ctx context.Context, runs string, scope *shared.DataScope, first int) (string, []any) {
	fCond, fArgs := filterspec.AssigneeScopeSQL("f.asset_id", "f.assigned_to", scope, first)
	aCond, aArgs := filterspec.ScopeSQL("a.id", scope, first+len(fArgs))
	cond := fmt.Sprintf(`(%[1]s.subject_id IS NULL
		OR EXISTS (SELECT 1 FROM findings f WHERE f.tenant_id = %[1]s.tenant_id AND f.id = %[1]s.subject_id AND %[2]s AND %[4]s)
		OR EXISTS (SELECT 1 FROM assets a WHERE a.tenant_id = %[1]s.tenant_id AND a.id = %[1]s.subject_id AND %[3]s))`,
		runs, fCond, aCond, runFindingVisibleSQL(ctx, "f", runs+".tenant_id", scope))
	return cond, append(fArgs, aArgs...)
}

// runFindingVisibleSQL is the findings list's pentest member-visibility rule
// for a run subject read by a person (scope non-nil): an administrator (the
// finding viewer the service recorded on ctx) sees every pentest finding of
// the tenant; anyone else, and a read with no viewer recorded (fail closed),
// only those of the campaigns they are a member of. The user is the typed
// scope user, never request text.
func runFindingVisibleSQL(ctx context.Context, alias, tenantExpr string, scope *shared.DataScope) string {
	if v, ok := shared.FindingViewerOf(ctx); ok && v.Admin {
		return sqlTrue
	}
	return vulnerability.FindingMemberVisibilitySQL(alias, tenantExpr, "'"+scope.UserID.String()+"'::uuid")
}

var _ automation.RunScopeReader = (*AutomationRunRepository)(nil)

// SubjectVisible implements automation.RunScopeReader.
func (r *AutomationRunRepository) SubjectVisible(ctx context.Context, tenantID, subjectID shared.ID, scope *shared.DataScope) (bool, error) {
	fCond, fArgs := filterspec.AssigneeScopeSQL("f.asset_id", "f.assigned_to", scope, 3)
	aCond, aArgs := filterspec.ScopeSQL("a.id", scope, 3+len(fArgs))
	args := append([]any{tenantID.String(), subjectID.String()}, fArgs...)
	args = append(args, aArgs...)
	var ok bool
	err := r.db.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM findings f WHERE f.tenant_id = $1 AND f.id = $2 AND `+fCond+` AND `+runFindingVisibleSQL(ctx, "f", "$1", scope)+`)
		OR EXISTS (SELECT 1 FROM assets a WHERE a.tenant_id = $1 AND a.id = $2 AND `+aCond+`)`, args...).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("check run subject scope: %w", err)
	}
	return ok, nil
}

// VisibleAssets implements automation.RunScopeReader.
func (r *AutomationRunRepository) VisibleAssets(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID, scope *shared.DataScope) (map[shared.ID]bool, error) {
	out := make(map[shared.ID]bool, len(assetIDs))
	if len(assetIDs) == 0 {
		return out, nil
	}
	ids := make([]string, len(assetIDs))
	for i, id := range assetIDs {
		ids[i] = id.String()
	}
	aCond, aArgs := filterspec.ScopeSQL("a.id", scope, 3)
	args := append([]any{tenantID.String(), pq.Array(ids)}, aArgs...)
	rows, err := r.db.QueryContext(ctx, `SELECT a.id FROM assets a WHERE a.tenant_id = $1 AND a.id = ANY($2::uuid[]) AND `+aCond, args...)
	if err != nil {
		return nil, fmt.Errorf("check run asset scope: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if id, err := shared.IDFromString(raw); err == nil {
			out[id] = true
		}
	}
	return out, rows.Err()
}

// AggregateTrace implements automation.RunScopeReader.
func (r *AutomationRunRepository) AggregateTrace(ctx context.Context, tenantID, workflowID shared.ID, mode automation.Mode, since time.Time, scope *shared.DataScope) (*automation.TraceAggregate, error) {
	args := []any{tenantID.String(), workflowID.String(), string(mode), since}
	cond := "TRUE"
	if scope != nil {
		var scopeArgs []any
		cond, scopeArgs = runSubjectScopeSQL(ctx, "ru", scope, len(args)+1)
		args = append(args, scopeArgs...)
	}
	runsCTE := `WITH r AS (
		SELECT ru.id FROM automation_runs ru
		 WHERE ru.tenant_id = $1 AND ru.automation_id = $2 AND ru.mode = $3 AND ru.created_at >= $4 AND ` + cond + `
		 ORDER BY ru.created_at DESC LIMIT 5000)`
	out := &automation.TraceAggregate{DeliveriesByChannel: map[string]int{}}
	if err := r.db.QueryRowContext(ctx, runsCTE+` SELECT count(*) FROM r`, args...).Scan(&out.Runs); err != nil {
		return nil, fmt.Errorf("count trace runs: %w", err)
	}
	if err := r.traceSteps(ctx, runsCTE, args, out); err != nil {
		return nil, err
	}
	if err := r.traceSkips(ctx, runsCTE, args, out); err != nil {
		return nil, err
	}
	rows, err := r.db.QueryContext(ctx, runsCTE+`
		SELECT d.channel, count(*) FROM automation_deliveries d JOIN r ON r.id = d.run_id
		 WHERE d.tenant_id = $1 GROUP BY d.channel`, args...)
	if err != nil {
		return nil, fmt.Errorf("aggregate trace deliveries: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ch string
		var n int
		if err := rows.Scan(&ch, &n); err != nil {
			return nil, err
		}
		out.DeliveriesByChannel[ch] = n
	}
	return out, rows.Err()
}

func (r *AutomationRunRepository) traceSteps(ctx context.Context, runsCTE string, args []any, out *automation.TraceAggregate) error {
	rows, err := r.db.QueryContext(ctx, runsCTE+`
		SELECT s.node_key, COALESCE(sum(s.in_count), 0), COALESCE(sum(s.out_count), 0)
		  FROM automation_run_steps s JOIN r ON r.id = s.automation_run_id
		 GROUP BY s.node_key ORDER BY s.node_key`, args...)
	if err != nil {
		return fmt.Errorf("aggregate trace steps: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var a automation.StepAggregate
		if err := rows.Scan(&a.NodeKey, &a.In, &a.Out); err != nil {
			return err
		}
		out.Steps = append(out.Steps, a)
	}
	return rows.Err()
}

func (r *AutomationRunRepository) traceSkips(ctx context.Context, runsCTE string, args []any, out *automation.TraceAggregate) error {
	rows, err := r.db.QueryContext(ctx, runsCTE+`
		SELECT s.node_key, e.key, sum(e.value::int)
		  FROM automation_run_steps s JOIN r ON r.id = s.automation_run_id, jsonb_each_text(s.skipped) e
		 GROUP BY s.node_key, e.key`, args...)
	if err != nil {
		return fmt.Errorf("aggregate trace skips: %w", err)
	}
	defer rows.Close()
	byKey := make(map[string]int, len(out.Steps))
	for i, st := range out.Steps {
		byKey[st.NodeKey] = i
	}
	for rows.Next() {
		var key, reason string
		var n int
		if err := rows.Scan(&key, &reason, &n); err != nil {
			return err
		}
		if i, ok := byKey[key]; ok {
			if out.Steps[i].Skipped == nil {
				out.Steps[i].Skipped = map[string]int{}
			}
			out.Steps[i].Skipped[reason] = n
		}
	}
	return rows.Err()
}

// ResumePaused implements automation.PausedRunResumer.
func (r *AutomationRunRepository) ResumePaused(ctx context.Context, tenantID, runID shared.ID) (bool, error) {
	res, err := r.db.ExecContext(ctx, `UPDATE automation_runs
		SET status = 'pending', pause_reason = NULL,
		    context = COALESCE(context, '{}'::jsonb) || '{"change_cap_confirmed": true}'::jsonb
		WHERE tenant_id = $1 AND id = $2 AND status = 'paused'`, tenantID.String(), runID.String())
	if err != nil {
		return false, fmt.Errorf("resume paused run: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// CountActiveDraftRuns implements automation.DraftRunCounter.
func (r *AutomationRunRepository) CountActiveDraftRuns(ctx context.Context, tenantID, workflowID shared.ID) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM automation_runs
		WHERE tenant_id = $1 AND automation_id = $2 AND mode = 'simulate' AND status IN ('pending', 'running')`,
		tenantID.String(), workflowID.String()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count active draft runs: %w", err)
	}
	return n, nil
}

// runModeOrLive is the stored mode of a run: a run built without one (an
// older caller) acts, so it is live.
func runModeOrLive(m automation.Mode) automation.Mode {
	if m.IsValid() {
		return m
	}
	return automation.ModeLive
}

func (r *AutomationRunRepository) selectQuery() string {
	return `
		SELECT ` + automationRunColumns + `
		FROM automation_runs
	`
}

func (r *AutomationRunRepository) buildWhereClause(ctx context.Context, filter automation.RunFilter) (string, []any) {
	var conditions []string
	var args []any

	if filter.TenantID != nil {
		args = append(args, filter.TenantID.String())
		conditions = append(conditions, fmt.Sprintf("tenant_id = $%d", len(args)))
	}

	if filter.WorkflowID != nil {
		args = append(args, filter.WorkflowID.String())
		conditions = append(conditions, fmt.Sprintf("automation_id = $%d", len(args)))
	}

	if filter.Status != nil {
		args = append(args, string(*filter.Status))
		conditions = append(conditions, fmt.Sprintf("status = $%d", len(args)))
	}

	if filter.TriggerType != nil {
		args = append(args, string(*filter.TriggerType))
		conditions = append(conditions, fmt.Sprintf("trigger_type = $%d", len(args)))
	}

	if filter.TriggeredBy != nil {
		args = append(args, filter.TriggeredBy.String())
		conditions = append(conditions, fmt.Sprintf("triggered_by = $%d", len(args)))
	}

	if filter.StartedFrom != nil {
		args = append(args, *filter.StartedFrom)
		conditions = append(conditions, fmt.Sprintf("started_at >= $%d", len(args)))
	}

	if filter.StartedTo != nil {
		args = append(args, *filter.StartedTo)
		conditions = append(conditions, fmt.Sprintf("started_at <= $%d", len(args)))
	}

	if filter.Mode != nil {
		args = append(args, string(*filter.Mode))
		conditions = append(conditions, fmt.Sprintf("mode = $%d", len(args)))
	}

	if filter.Scope != nil {
		cond, scopeArgs := runSubjectScopeSQL(ctx, "automation_runs", filter.Scope, len(args)+1)
		args = append(args, scopeArgs...)
		conditions = append(conditions, cond)
	}

	if len(conditions) == 0 {
		return "", nil
	}

	return strings.Join(conditions, " AND "), args
}

func (r *AutomationRunRepository) scanRun(row *sql.Row) (*automation.Run, error) {
	run, err := scanAutomationRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to scan workflow run: %w", err)
	}
	return run, nil
}

func (r *AutomationRunRepository) scanRunFromRows(rows *sql.Rows) (*automation.Run, error) {
	run, err := scanAutomationRun(rows)
	if err != nil {
		return nil, fmt.Errorf("failed to scan workflow run from rows: %w", err)
	}
	return run, nil
}

// automationRunColumns is the column list every run read selects, in the
// order scanAutomationRun reads it.
const automationRunColumns = `id, automation_id, tenant_id, trigger_type, trigger_data,
		       status, error_message, context,
		       total_nodes, completed_nodes, failed_nodes,
		       started_at, completed_at, triggered_by, created_at,
		       subject_id, mode, version_id, pause_reason`

// scanAutomationRun reads one row selected with automationRunColumns.
func scanAutomationRun(row interface{ Scan(dest ...any) error }) (*automation.Run, error) {
	run := &automation.Run{}
	var (
		id, workflowID, tenantID, triggerType, status, mode string
		triggerData, runContext                             []byte
		errorMessage, triggeredBy, subjectID, versionID     sql.NullString
		pauseReason                                         sql.NullString
	)
	if err := row.Scan(
		&id, &workflowID, &tenantID, &triggerType, &triggerData,
		&status, &errorMessage, &runContext,
		&run.TotalNodes, &run.CompletedNodes, &run.FailedNodes,
		&run.StartedAt, &run.CompletedAt, &triggeredBy, &run.CreatedAt,
		&subjectID, &mode, &versionID, &pauseReason,
	); err != nil {
		return nil, err
	}
	run.ID, _ = shared.IDFromString(id)
	run.WorkflowID, _ = shared.IDFromString(workflowID)
	run.TenantID, _ = shared.IDFromString(tenantID)
	run.TriggerType = automation.TriggerType(triggerType)
	run.Status = automation.RunStatus(status)
	run.ErrorMessage = errorMessage.String
	run.Mode = automation.Mode(mode)
	run.PauseReason = pauseReason.String
	if len(triggerData) > 0 {
		_ = json.Unmarshal(triggerData, &run.TriggerData)
	}
	if len(runContext) > 0 {
		_ = json.Unmarshal(runContext, &run.Context)
	}
	run.TriggeredBy = parseNullID(triggeredBy)
	run.SubjectID = parseNullID(subjectID)
	run.VersionID = parseNullID(versionID)
	return run, nil
}

// automationRunStepColumns is the column list every run step read selects,
// in the order scanNodeRun reads it.
const automationRunStepColumns = `id, automation_run_id, node_id, node_key, node_type,
		       status, error_message, error_code,
		       input, output, condition_result,
		       started_at, completed_at, created_at,
		       in_count, out_count, skipped`

// skippedJSON is the stored form of a step's per-reason skipped counts.
func skippedJSON(m map[string]int) []byte {
	if len(m) == 0 {
		return []byte("{}")
	}
	b, err := json.Marshal(m)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// scanNodeRun scans a workflow node run from rows.
func scanNodeRun(rows *sql.Rows) (*automation.NodeRun, error) {
	nr := &automation.NodeRun{}
	var (
		id              string
		workflowRunID   string
		nodeID          string
		nodeType        string
		status          string
		errorCode       sql.NullString
		input           []byte
		output          []byte
		conditionResult sql.NullBool
		skipped         []byte
	)

	var errorMessage sql.NullString
	err := rows.Scan(
		&id,
		&workflowRunID,
		&nodeID,
		&nr.NodeKey,
		&nodeType,
		&status,
		&errorMessage,
		&errorCode,
		&input,
		&output,
		&conditionResult,
		&nr.StartedAt,
		&nr.CompletedAt,
		&nr.CreatedAt,
		&nr.InCount,
		&nr.OutCount,
		&skipped,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to scan node run: %w", err)
	}

	nr.ID, _ = shared.IDFromString(id)
	nr.WorkflowRunID, _ = shared.IDFromString(workflowRunID)
	nr.NodeID, _ = shared.IDFromString(nodeID)
	nr.NodeType = automation.NodeType(nodeType)
	nr.Status = automation.NodeRunStatus(status)
	nr.ErrorMessage = errorMessage.String

	if errorCode.Valid {
		nr.ErrorCode = errorCode.String
	}
	if len(input) > 0 {
		_ = json.Unmarshal(input, &nr.Input)
	}
	if len(output) > 0 {
		_ = json.Unmarshal(output, &nr.Output)
	}
	if conditionResult.Valid {
		nr.ConditionResult = &conditionResult.Bool
	}
	if len(skipped) > 0 {
		_ = json.Unmarshal(skipped, &nr.Skipped)
	}

	return nr, nil
}

// HasRecentSubjectRun implements automation.RecentSubjectRunChecker.
func (r *AutomationRunRepository) HasRecentSubjectRun(ctx context.Context, tenantID, workflowID, subjectID shared.ID, triggerType automation.TriggerType, since time.Time) (bool, error) {
	var found bool
	err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM automation_runs
		 WHERE tenant_id = $1 AND automation_id = $2 AND subject_id = $3
		   AND trigger_type = $4 AND created_at > $5)`,
		tenantID.String(), workflowID.String(), subjectID.String(), string(triggerType), since).Scan(&found)
	if err != nil {
		return false, fmt.Errorf("failed to check recent subject run: %w", err)
	}
	return found, nil
}

// LatestOutcomes implements automation.RunOutcomeReader.
func (r *AutomationRunRepository) LatestOutcomes(ctx context.Context, tenantID, workflowID shared.ID, n int) ([]automation.RunStatus, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT status FROM automation_runs
		 WHERE tenant_id = $1 AND automation_id = $2 AND status IN ('completed', 'failed')
		   AND COALESCE(error_message, '') NOT LIKE $3
		 ORDER BY created_at DESC
		 LIMIT $4`,
		tenantID.String(), workflowID.String(), automation.ThrottledRunPrefix+"%", n)
	if err != nil {
		return nil, fmt.Errorf("failed to read latest run outcomes: %w", err)
	}
	defer rows.Close()
	out := make([]automation.RunStatus, 0, n)
	for rows.Next() {
		var st string
		if err := rows.Scan(&st); err != nil {
			return nil, fmt.Errorf("failed to scan run outcome: %w", err)
		}
		out = append(out, automation.RunStatus(st))
	}
	return out, rows.Err()
}

// continuedKey marks in a run's context that it was continued once after
// its server stopped.
const continuedKey = "continued_after_restart"

// outsideStepRunning is true for a run (alias r) with a step under way that
// changes something outside the run: it may or may not have happened.
const outsideStepRunning = `EXISTS (SELECT 1 FROM automation_run_steps s
	WHERE s.automation_run_id = r.id AND s.status = 'running' AND s.node_type IN ('action', 'notification'))`

// endRunsSQL fails the runs of the CTE picked (id, reason) with their open
// steps, and counts them.
const endRunsSQL = `, ended AS (
		UPDATE automation_runs r
		   SET status = 'failed', error_message = p.reason, completed_at = NOW()
		  FROM picked p WHERE r.id = p.id
		RETURNING r.id, p.reason
	), steps AS (
		UPDATE automation_run_steps s
		   SET status = 'failed', error_message = e.reason, error_code = 'RUN_INTERRUPTED', completed_at = NOW()
		  FROM ended e WHERE s.automation_run_id = e.id AND s.status IN ('pending', 'running')
	)
	SELECT COUNT(*) FROM ended`

// RecoverRuns implements automation.RunRecovery. Each statement locks the
// runs it picks and skips those another server holds.
func (r *AutomationRunRepository) RecoverRuns(ctx context.Context, in automation.RecoverRunsInput) (automation.RecoveredRuns, error) {
	var out automation.RecoveredRuns

	// Interrupted runs that must not go on.
	var interrupted int64
	if err := r.db.QueryRowContext(ctx, `
		WITH picked AS (
			SELECT r.id, CASE WHEN `+outsideStepRunning+` THEN $2::text ELSE $3::text END AS reason
			  FROM automation_runs r
			 WHERE r.status = 'running' AND COALESCE(r.started_at, r.created_at) < $1
			   AND (COALESCE(r.context ->> '`+continuedKey+`', '') = 'true' OR `+outsideStepRunning+`)
			   FOR UPDATE OF r SKIP LOCKED
		)`+endRunsSQL, in.StartedBefore, in.UnsafeReason, in.RepeatReason).Scan(&interrupted); err != nil {
		return out, fmt.Errorf("end interrupted runs: %w", err)
	}

	// The others go on from their last finished step: a trigger or condition
	// step under way changed nothing and runs again.
	if err := r.db.QueryRowContext(ctx, `
		WITH picked AS (
			SELECT r.id FROM automation_runs r
			 WHERE r.status = 'running' AND COALESCE(r.started_at, r.created_at) < $1
			   AND COALESCE(r.context ->> '`+continuedKey+`', '') <> 'true' AND NOT `+outsideStepRunning+`
			   FOR UPDATE OF r SKIP LOCKED
		), waiting AS (
			UPDATE automation_runs r
			   SET status = 'pending',
			       context = CASE WHEN jsonb_typeof(r.context) = 'object' THEN r.context ELSE '{}'::jsonb END
			           || jsonb_build_object('`+continuedKey+`', true)
			  FROM picked p WHERE r.id = p.id
			RETURNING r.id
		), steps AS (
			UPDATE automation_run_steps s SET status = 'pending', started_at = NULL
			  FROM waiting w WHERE s.automation_run_id = w.id AND s.status = 'running'
		)
		SELECT COUNT(*) FROM waiting`, in.StartedBefore).Scan(&out.Continued); err != nil {
		return out, fmt.Errorf("continue interrupted runs: %w", err)
	}

	// Runs that waited too long to start now. One a publisher let go past its
	// change cap, or one already under way, keeps its own age and is left.
	var expired int64
	if err := r.db.QueryRowContext(ctx, `
		WITH picked AS (
			SELECT r.id, $2::text AS reason FROM automation_runs r
			 WHERE r.status = 'pending' AND r.created_at < $1 AND r.started_at IS NULL
			   FOR UPDATE OF r SKIP LOCKED
		)`+endRunsSQL, in.PendingBefore, in.ExpiredReason).Scan(&expired); err != nil {
		return out, fmt.Errorf("end expired runs: %w", err)
	}
	out.Failed = interrupted + expired
	return out, nil
}

// WaitingRuns implements automation.RunRecovery.
func (r *AutomationRunRepository) WaitingRuns(ctx context.Context, before time.Time, limit int) ([]automation.RunRef, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT tenant_id, id FROM automation_runs
		WHERE status = 'pending' AND created_at < $1 ORDER BY created_at, id LIMIT $2`, before, limit)
	if err != nil {
		return nil, fmt.Errorf("list waiting runs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []automation.RunRef
	for rows.Next() {
		var tenant, id string
		if err := rows.Scan(&tenant, &id); err != nil {
			return nil, fmt.Errorf("list waiting runs: %w", err)
		}
		var ref automation.RunRef
		if ref.TenantID, err = shared.IDFromString(tenant); err != nil {
			return nil, err
		}
		if ref.ID, err = shared.IDFromString(id); err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, rows.Err()
}

// ClaimPending implements automation.RunClaimer.
func (r *AutomationRunRepository) ClaimPending(ctx context.Context, tenantID, runID shared.ID, startedAt time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx, `UPDATE automation_runs SET status = 'running', started_at = $3
		WHERE tenant_id = $1 AND id = $2 AND status = 'pending'`, tenantID.String(), runID.String(), startedAt)
	if err != nil {
		return false, fmt.Errorf("claim run: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// FailPending implements automation.RunClaimer.
func (r *AutomationRunRepository) FailPending(ctx context.Context, tenantID, runID shared.ID, reason string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `UPDATE automation_runs SET status = 'failed', error_message = $3, completed_at = NOW()
		WHERE tenant_id = $1 AND id = $2 AND status = 'pending'`, tenantID.String(), runID.String(), reason)
	if err != nil {
		return false, fmt.Errorf("fail waiting run: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}
