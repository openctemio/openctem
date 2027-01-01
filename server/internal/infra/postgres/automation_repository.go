package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	"github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// AutomationRepository implements automation.WorkflowRepository using PostgreSQL.
type AutomationRepository struct {
	db *DB
}

// NewAutomationRepository creates a new AutomationRepository.
func NewAutomationRepository(db *DB) *AutomationRepository {
	return &AutomationRepository{db: db}
}

// automationExecer runs a statement on the pool or inside a transaction.
type automationExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Create persists a new workflow.
func (r *AutomationRepository) Create(ctx context.Context, w *automation.Workflow) error {
	return insertAutomation(ctx, r.db, w)
}

func insertAutomation(ctx context.Context, ex automationExecer, w *automation.Workflow) error {
	query := `
		INSERT INTO automations (
			id, tenant_id, name, description, is_active, tags,
			total_runs, successful_runs, failed_runs,
			created_by, created_at, updated_at, mode, max_changes_per_run
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
	`

	_, err := ex.ExecContext(ctx, query,
		w.ID.String(),
		w.TenantID.String(),
		w.Name,
		w.Description,
		w.IsActive,
		pq.Array(w.Tags),
		w.TotalRuns,
		w.SuccessfulRuns,
		w.FailedRuns,
		nullID(w.CreatedBy),
		w.CreatedAt,
		w.UpdatedAt,
		string(modeOrSimulate(w.Mode)),
		w.MaxChangesPerRun,
	)

	if err != nil {
		if isUniqueViolation(err) {
			return shared.NewDomainError("ALREADY_EXISTS", "workflow already exists", shared.ErrAlreadyExists)
		}
		return fmt.Errorf("failed to create workflow: %w", err)
	}

	return nil
}

// GetByID retrieves a workflow by its ID.
func (r *AutomationRepository) GetByID(ctx context.Context, id shared.ID) (*automation.Workflow, error) {
	query := r.selectQuery() + " WHERE id = $1"
	row := r.db.QueryRowContext(ctx, query, id.String())
	return r.scanWorkflow(row)
}

// GetByTenantAndID retrieves a workflow by tenant and ID.
func (r *AutomationRepository) GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*automation.Workflow, error) {
	query := r.selectQuery() + " WHERE tenant_id = $1 AND id = $2"
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), id.String())
	return r.scanWorkflow(row)
}

// GetByName retrieves a workflow by name.
func (r *AutomationRepository) GetByName(ctx context.Context, tenantID shared.ID, name string) (*automation.Workflow, error) {
	query := r.selectQuery() + " WHERE tenant_id = $1 AND name = $2"
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), name)
	return r.scanWorkflow(row)
}

// List lists workflows with filters and pagination.
func (r *AutomationRepository) List(ctx context.Context, filter automation.WorkflowFilter, page pagination.Pagination) (pagination.Result[*automation.Workflow], error) {
	var result pagination.Result[*automation.Workflow]

	baseQuery := r.selectQuery()
	countQuery := "SELECT COUNT(*) FROM automations"
	whereClause, args := r.buildWhereClause(filter)

	if whereClause != "" {
		baseQuery += " WHERE " + whereClause
		countQuery += " WHERE " + whereClause
	}

	// Get total count
	var total int64
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return result, fmt.Errorf("failed to count workflows: %w", err)
	}

	// Apply pagination
	offset := (page.Page - 1) * page.PerPage
	baseQuery += fmt.Sprintf(" ORDER BY created_at DESC LIMIT %d OFFSET %d", page.PerPage, offset)

	rows, err := r.db.QueryContext(ctx, baseQuery, args...)
	if err != nil {
		return result, fmt.Errorf("failed to list workflows: %w", err)
	}
	defer rows.Close()

	var workflows []*automation.Workflow
	for rows.Next() {
		w, err := r.scanWorkflowFromRows(rows)
		if err != nil {
			return result, err
		}
		workflows = append(workflows, w)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}

	if err := r.attachSummaries(ctx, filter.TenantID, workflows); err != nil {
		return result, err
	}

	return pagination.NewResult(workflows, total, page), nil
}

// attachSummaries sets the Summary of each listed workflow: the kinds of its
// trigger and steps, never a configuration value, read inside the tenant (each
// read joins automations on tenant_id). A simulate automation runs its draft,
// so its draft is shown. A running automation executes its published version:
// when that version differs from the draft, the version's kinds are shown and
// DraftChanged is set, so the list never shows a step that does not run.
//
// Cost: one read of the draft nodes for the page; when the page holds running
// automations, one more for their draft edges and one for their published
// versions. All three are by id list, never one per row.
func (r *AutomationRepository) attachSummaries(ctx context.Context, tenantID *shared.ID, workflows []*automation.Workflow) error {
	if tenantID == nil || len(workflows) == 0 {
		return nil
	}
	ids := make([]string, len(workflows))
	for i, w := range workflows {
		ids[i] = w.ID.String()
	}
	tid := tenantID.String()

	nodes, err := r.summaryNodes(ctx, tid, ids)
	if err != nil {
		return err
	}

	// Running automations with a published version: compare it with the draft.
	var runningIDs, versionIDs []string
	for _, w := range workflows {
		if w.Mode == automation.ModeLive && w.PublishedVersionID != nil {
			runningIDs = append(runningIDs, w.ID.String())
			versionIDs = append(versionIDs, w.PublishedVersionID.String())
		}
	}
	edges := map[string][]*automation.Edge{}
	published := map[string]automation.Definition{}
	if len(runningIDs) > 0 {
		if edges, err = r.summaryEdges(ctx, tid, runningIDs); err != nil {
			return err
		}
		if published, err = r.summaryVersions(ctx, tid, versionIDs); err != nil {
			return err
		}
	}

	for _, w := range workflows {
		draft := nodes[w.ID.String()]
		w.Summary = summarizeNodes(draft)
		if w.Mode != automation.ModeLive || w.PublishedVersionID == nil {
			continue
		}
		def, ok := published[w.PublishedVersionID.String()]
		if !ok {
			continue
		}
		cur := automation.DefinitionOf(&automation.Workflow{
			Nodes: draft, Edges: edges[w.ID.String()], MaxChangesPerRun: w.MaxChangesPerRun,
		})
		if cur.Digest() == def.Digest() {
			continue
		}
		stored := make([]*automation.Node, 0, len(def.Nodes))
		for _, n := range def.Nodes {
			stored = append(stored, &automation.Node{NodeKey: n.NodeKey, NodeType: n.NodeType, Config: n.Config})
		}
		w.Summary = summarizeNodes(stored)
		w.Summary.DraftChanged = true
	}
	return nil
}

// summaryNodes reads the draft nodes of the given automations in builder order.
func (r *AutomationRepository) summaryNodes(ctx context.Context, tid string, ids []string) (map[string][]*automation.Node, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT n.id, n.automation_id, n.node_key, n.node_type, n.name, n.description,
		       n.ui_position_x, n.ui_position_y, n.config, n.created_at
		FROM automation_nodes n
		JOIN automations a ON a.id = n.automation_id
		WHERE a.tenant_id = $1 AND n.automation_id = ANY($2)
		ORDER BY n.automation_id, n.created_at ASC, n.node_key ASC`, tid, pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("failed to summarize workflows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	nodes := make(map[string][]*automation.Node, len(ids))
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		nodes[n.WorkflowID.String()] = append(nodes[n.WorkflowID.String()], n)
	}
	return nodes, rows.Err()
}

// summaryEdges reads the draft links of the given automations.
func (r *AutomationRepository) summaryEdges(ctx context.Context, tid string, ids []string) (map[string][]*automation.Edge, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT e.id, e.automation_id, e.source_node_key, e.target_node_key, e.source_handle, e.label, e.created_at
		FROM automation_edges e
		JOIN automations a ON a.id = e.automation_id
		WHERE a.tenant_id = $1 AND e.automation_id = ANY($2)`, tid, pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("failed to summarize workflow edges: %w", err)
	}
	defer func() { _ = rows.Close() }()
	edges := map[string][]*automation.Edge{}
	for rows.Next() {
		e, err := scanEdge(rows)
		if err != nil {
			return nil, err
		}
		edges[e.WorkflowID.String()] = append(edges[e.WorkflowID.String()], e)
	}
	return edges, rows.Err()
}

// summaryVersions reads the published definitions with the given version ids.
func (r *AutomationRepository) summaryVersions(ctx context.Context, tid string, versionIDs []string) (map[string]automation.Definition, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT v.id, v.definition
		FROM automation_versions v
		WHERE v.tenant_id = $1 AND v.id = ANY($2)`, tid, pq.Array(versionIDs))
	if err != nil {
		return nil, fmt.Errorf("failed to summarize workflow versions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	published := map[string]automation.Definition{}
	for rows.Next() {
		var vid string
		var raw []byte
		if err := rows.Scan(&vid, &raw); err != nil {
			return nil, fmt.Errorf("failed to scan workflow version: %w", err)
		}
		var def automation.Definition
		if json.Unmarshal(raw, &def) == nil {
			published[vid] = def
		}
	}
	return published, rows.Err()
}

// summarizeNodes reduces nodes, in the order given, to the kinds of the first
// trigger and of each other step.
func summarizeNodes(nodes []*automation.Node) *automation.WorkflowSummary {
	sum := &automation.WorkflowSummary{}
	for _, n := range nodes {
		switch n.NodeType {
		case automation.NodeTypeTrigger:
			if sum.TriggerType == "" {
				sum.TriggerType = string(n.Config.TriggerType)
			}
		case automation.NodeTypeAction:
			sum.Steps = append(sum.Steps, automation.StepKind{NodeType: string(n.NodeType), Kind: string(n.Config.ActionType)})
		case automation.NodeTypeNotification:
			sum.Steps = append(sum.Steps, automation.StepKind{NodeType: string(n.NodeType), Kind: string(n.Config.NotificationType)})
		default:
			sum.Steps = append(sum.Steps, automation.StepKind{NodeType: string(n.NodeType)})
		}
	}
	return sum
}

// Update updates a workflow.
func (r *AutomationRepository) Update(ctx context.Context, w *automation.Workflow) error {
	return updateAutomation(ctx, r.db, w)
}

func updateAutomation(ctx context.Context, ex automationExecer, w *automation.Workflow) error {
	query := `
		UPDATE automations
		SET name = $2, description = $3, is_active = $4, tags = $5,
		    total_runs = $6, successful_runs = $7, failed_runs = $8,
		    last_run_id = $9, last_run_at = $10, last_run_status = $11,
		    updated_at = $12, disabled_reason = $13, max_changes_per_run = $14
		WHERE id = $1 AND tenant_id = $15
	`

	result, err := ex.ExecContext(ctx, query,
		w.ID.String(),
		w.Name,
		w.Description,
		w.IsActive,
		pq.Array(w.Tags),
		w.TotalRuns,
		w.SuccessfulRuns,
		w.FailedRuns,
		nullID(w.LastRunID),
		w.LastRunAt,
		w.LastRunStatus,
		w.UpdatedAt,
		nullString(w.DisabledReason),
		w.MaxChangesPerRun,
		w.TenantID.String(),
	)

	if err != nil {
		return fmt.Errorf("failed to update workflow: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return shared.ErrNotFound
	}

	return nil
}

// Delete deletes workflow id of tenantID.
func (r *AutomationRepository) Delete(ctx context.Context, tenantID, id shared.ID) error {
	return deleteAutomation(ctx, r.db, tenantID, id)
}

func deleteAutomation(ctx context.Context, ex automationExecer, tenantID, id shared.ID) error {
	query := "DELETE FROM automations WHERE id = $1 AND tenant_id = $2"
	result, err := ex.ExecContext(ctx, query, id.String(), tenantID.String())
	if err != nil {
		return fmt.Errorf("failed to delete workflow: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return shared.ErrNotFound
	}

	return nil
}

// GetWithGraph retrieves a workflow with its nodes and edges.
func (r *AutomationRepository) GetWithGraph(ctx context.Context, id shared.ID) (*automation.Workflow, error) {
	w, err := r.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	// Load nodes
	nodesQuery := `
		SELECT id, automation_id, node_key, node_type, name, description,
		       ui_position_x, ui_position_y, config, created_at
		FROM automation_nodes
		WHERE automation_id = $1
		ORDER BY created_at ASC
	`

	nodesRows, err := r.db.QueryContext(ctx, nodesQuery, id.String())
	if err != nil {
		return nil, fmt.Errorf("failed to load workflow nodes: %w", err)
	}
	defer nodesRows.Close()

	for nodesRows.Next() {
		node, err := scanNode(nodesRows)
		if err != nil {
			return nil, err
		}
		w.Nodes = append(w.Nodes, node)
	}
	if err := nodesRows.Err(); err != nil {
		return nil, fmt.Errorf("failed to load workflow nodes: %w", err)
	}

	// Load edges
	edgesQuery := `
		SELECT id, automation_id, source_node_key, target_node_key,
		       source_handle, label, created_at
		FROM automation_edges
		WHERE automation_id = $1
	`

	edgesRows, err := r.db.QueryContext(ctx, edgesQuery, id.String())
	if err != nil {
		return nil, fmt.Errorf("failed to load workflow edges: %w", err)
	}
	defer edgesRows.Close()

	for edgesRows.Next() {
		edge, err := scanEdge(edgesRows)
		if err != nil {
			return nil, err
		}
		w.Edges = append(w.Edges, edge)
	}
	if err := edgesRows.Err(); err != nil {
		return nil, fmt.Errorf("failed to load workflow edges: %w", err)
	}

	return w, nil
}

func (r *AutomationRepository) selectQuery() string {
	return `
		SELECT ` + automationColumns + `
		FROM automations
	`
}

func (r *AutomationRepository) buildWhereClause(filter automation.WorkflowFilter) (string, []any) {
	var conditions []string
	var args []any

	if filter.TenantID != nil {
		args = append(args, filter.TenantID.String())
		conditions = append(conditions, fmt.Sprintf("tenant_id = $%d", len(args)))
	}

	if filter.IsActive != nil {
		args = append(args, *filter.IsActive)
		conditions = append(conditions, fmt.Sprintf("is_active = $%d", len(args)))
	}

	if filter.Search != "" {
		args = append(args, wrapLikePattern(filter.Search))
		conditions = append(conditions, fmt.Sprintf("(name ILIKE $%d OR description ILIKE $%d)", len(args), len(args)))
	}

	if len(conditions) == 0 {
		return "", nil
	}

	return strings.Join(conditions, " AND "), args
}

// automationColumns is the column list every automation read selects, in
// the order scanAutomation reads it (prefix "w." where a join needs it).
const automationColumns = `id, tenant_id, name, description, is_active, tags,
		       total_runs, successful_runs, failed_runs,
		       last_run_id, last_run_at, last_run_status,
		       created_by, created_at, updated_at, disabled_reason,
		       mode, published_version_id, max_changes_per_run, owner_refused_at`

// automationColumnsW is automationColumns qualified with the alias w.
const automationColumnsW = `w.id, w.tenant_id, w.name, w.description, w.is_active, w.tags,
		       w.total_runs, w.successful_runs, w.failed_runs,
		       w.last_run_id, w.last_run_at, w.last_run_status,
		       w.created_by, w.created_at, w.updated_at, w.disabled_reason,
		       w.mode, w.published_version_id, w.max_changes_per_run, w.owner_refused_at`

func (r *AutomationRepository) scanWorkflow(row *sql.Row) (*automation.Workflow, error) {
	w, err := scanAutomation(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to scan workflow: %w", err)
	}
	return w, nil
}

func (r *AutomationRepository) scanWorkflowFromRows(rows *sql.Rows) (*automation.Workflow, error) {
	w, err := scanAutomation(rows)
	if err != nil {
		return nil, fmt.Errorf("failed to scan workflow from rows: %w", err)
	}
	return w, nil
}

// scanAutomation reads one row selected with automationColumns.
func scanAutomation(row interface{ Scan(dest ...any) error }) (*automation.Workflow, error) {
	return scanAutomationWith(row)
}

// scanAutomationWith reads automationColumns followed by extra columns.
func scanAutomationWith(row interface{ Scan(dest ...any) error }, extra ...any) (*automation.Workflow, error) {
	w := &automation.Workflow{}
	var (
		id             string
		tenantID       string
		tags           pq.StringArray
		lastRunID      sql.NullString
		lastRunStatus  sql.NullString
		createdBy      sql.NullString
		disabledReason sql.NullString
		mode           string
		publishedVer   sql.NullString
	)
	dest := []any{
		&id,
		&tenantID,
		&w.Name,
		&w.Description,
		&w.IsActive,
		&tags,
		&w.TotalRuns,
		&w.SuccessfulRuns,
		&w.FailedRuns,
		&lastRunID,
		&w.LastRunAt,
		&lastRunStatus,
		&createdBy,
		&w.CreatedAt,
		&w.UpdatedAt,
		&disabledReason,
		&mode,
		&publishedVer,
		&w.MaxChangesPerRun,
		&w.OwnerRefusedAt,
	}
	if err := scanNullAsZero(row, append(dest, extra...)...); err != nil {
		return nil, err
	}
	w.Mode = automation.Mode(mode)
	if publishedVer.Valid {
		vid, _ := shared.IDFromString(publishedVer.String)
		w.PublishedVersionID = &vid
	}

	w.ID, _ = shared.IDFromString(id)
	w.TenantID, _ = shared.IDFromString(tenantID)
	w.Tags = tags
	w.DisabledReason = disabledReason.String

	if lastRunID.Valid {
		runID, _ := shared.IDFromString(lastRunID.String)
		w.LastRunID = &runID
	}
	if lastRunStatus.Valid {
		w.LastRunStatus = lastRunStatus.String
	}
	if createdBy.Valid {
		createdByID, _ := shared.IDFromString(createdBy.String)
		w.CreatedBy = &createdByID
	}
	return w, nil
}

// scanNode scans a workflow node from rows.
func scanNode(rows *sql.Rows) (*automation.Node, error) {
	n := &automation.Node{}
	var (
		id         string
		workflowID string
		nodeType   string
		config     []byte
	)

	err := scanNullAsZero(rows,
		&id,
		&workflowID,
		&n.NodeKey,
		&nodeType,
		&n.Name,
		&n.Description,
		&n.UIPosition.X,
		&n.UIPosition.Y,
		&config,
		&n.CreatedAt,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to scan workflow node: %w", err)
	}

	n.ID, _ = shared.IDFromString(id)
	n.WorkflowID, _ = shared.IDFromString(workflowID)
	n.NodeType = automation.NodeType(nodeType)

	if len(config) > 0 {
		_ = json.Unmarshal(config, &n.Config)
	}

	return n, nil
}

// scanEdge scans a workflow edge from rows.
func scanEdge(rows *sql.Rows) (*automation.Edge, error) {
	e := &automation.Edge{}
	var (
		id           string
		workflowID   string
		sourceHandle sql.NullString
		label        sql.NullString
	)

	err := rows.Scan(
		&id,
		&workflowID,
		&e.SourceNodeKey,
		&e.TargetNodeKey,
		&sourceHandle,
		&label,
		&e.CreatedAt,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to scan workflow edge: %w", err)
	}

	e.ID, _ = shared.IDFromString(id)
	e.WorkflowID, _ = shared.IDFromString(workflowID)

	if sourceHandle.Valid {
		e.SourceHandle = sourceHandle.String
	}
	if label.Valid {
		e.Label = label.String
	}

	return e, nil
}

// ListActiveWithTriggerType lists active workflows that have a trigger node
// with the specified trigger type. Returns workflows with their full graph.
// Uses a single optimized query with JOINs instead of N+1 queries.
func (r *AutomationRepository) ListActiveWithTriggerType(ctx context.Context, tenantID shared.ID, triggerType automation.TriggerType) ([]*automation.Workflow, error) {
	// Query to find workflows with matching trigger type in their nodes
	// Uses subquery to filter workflows, then loads full graph
	// A live automation is matched on its published version's trigger, a
	// simulate one on its draft: an unpublished edit never changes what
	// starts a live automation.
	query := `
		SELECT ` + automationColumnsW + `, v.definition
		FROM automations w
		LEFT JOIN automation_versions v ON v.id = w.published_version_id AND v.tenant_id = w.tenant_id
		WHERE w.tenant_id = $1
		  AND w.is_active = true
		  AND (
		        (w.mode = 'live' AND v.definition->'nodes' @> jsonb_build_array(jsonb_build_object(
		             'node_type', 'trigger', 'config', jsonb_build_object('trigger_type', $2::text))))
		     OR (w.mode = 'simulate' AND EXISTS (
		             SELECT 1 FROM automation_nodes n
		              WHERE n.automation_id = w.id AND n.node_type = 'trigger' AND n.config->>'trigger_type' = $2))
		  )
		ORDER BY w.created_at DESC
	`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), string(triggerType))
	if err != nil {
		return nil, fmt.Errorf("failed to list workflows with trigger type: %w", err)
	}
	defer rows.Close()

	// Collect workflow IDs for batch loading nodes/edges
	var workflows []*automation.Workflow
	workflowIDs := make([]string, 0)
	published := make(map[string]automation.Definition)

	for rows.Next() {
		var def []byte
		w, err := scanAutomationWith(rows, &def)
		if err != nil {
			return nil, fmt.Errorf("failed to scan workflow from rows: %w", err)
		}
		workflows = append(workflows, w)
		if w.Mode == automation.ModeLive {
			var d automation.Definition
			if err := json.Unmarshal(def, &d); err != nil {
				return nil, fmt.Errorf("decode published definition: %w", err)
			}
			published[w.ID.String()] = d
			continue
		}
		workflowIDs = append(workflowIDs, w.ID.String())
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if len(workflowIDs) == 0 {
		for i, w := range workflows {
			workflows[i] = published[w.ID.String()].Materialize(w)
		}
		return workflows, nil
	}

	// Batch load all nodes for all workflows in a single query
	nodesQuery := `
		SELECT id, automation_id, node_key, node_type, name, description,
		       ui_position_x, ui_position_y, config, created_at
		FROM automation_nodes
		WHERE automation_id = ANY($1)
		ORDER BY automation_id, created_at ASC
	`

	nodesRows, err := r.db.QueryContext(ctx, nodesQuery, pq.Array(workflowIDs))
	if err != nil {
		return nil, fmt.Errorf("failed to batch load workflow nodes: %w", err)
	}
	defer nodesRows.Close()

	// Map nodes to workflows
	nodesByWorkflow := make(map[string][]*automation.Node)
	for nodesRows.Next() {
		node, err := scanNode(nodesRows)
		if err != nil {
			return nil, err
		}
		wfID := node.WorkflowID.String()
		nodesByWorkflow[wfID] = append(nodesByWorkflow[wfID], node)
	}
	if err := nodesRows.Err(); err != nil {
		return nil, fmt.Errorf("failed to load workflow nodes: %w", err)
	}

	// Batch load all edges for all workflows in a single query
	edgesQuery := `
		SELECT id, automation_id, source_node_key, target_node_key,
		       source_handle, label, created_at
		FROM automation_edges
		WHERE automation_id = ANY($1)
	`

	edgesRows, err := r.db.QueryContext(ctx, edgesQuery, pq.Array(workflowIDs))
	if err != nil {
		return nil, fmt.Errorf("failed to batch load workflow edges: %w", err)
	}
	defer edgesRows.Close()

	// Map edges to workflows
	edgesByWorkflow := make(map[string][]*automation.Edge)
	for edgesRows.Next() {
		edge, err := scanEdge(edgesRows)
		if err != nil {
			return nil, err
		}
		wfID := edge.WorkflowID.String()
		edgesByWorkflow[wfID] = append(edgesByWorkflow[wfID], edge)
	}
	if err := edgesRows.Err(); err != nil {
		return nil, fmt.Errorf("failed to load workflow edges: %w", err)
	}

	// Assign nodes and edges to workflows: the published version's graph for
	// a live automation, the draft for a simulate one.
	for i, w := range workflows {
		wfID := w.ID.String()
		if d, ok := published[wfID]; ok {
			workflows[i] = d.Materialize(w)
			continue
		}
		w.Nodes = nodesByWorkflow[wfID]
		w.Edges = edgesByWorkflow[wfID]
	}

	return workflows, nil
}

// SetMode implements automation.ModeSetter.
func (r *AutomationRepository) SetMode(ctx context.Context, tenantID, id shared.ID, mode automation.Mode) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE automations SET mode = $3, updated_at = NOW() WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String(), string(mode))
	if err != nil {
		return fmt.Errorf("failed to set automation mode: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return shared.ErrNotFound
	}
	return nil
}

func modeOrSimulate(m automation.Mode) automation.Mode {
	if m.IsValid() {
		return m
	}
	return automation.ModeSimulate
}

// MarkOwnerRefused implements automation.OwnerRefusalMarker.
func (r *AutomationRepository) MarkOwnerRefused(ctx context.Context, tenantID, id shared.ID) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE automations SET owner_refused_at = NOW() WHERE tenant_id = $1 AND id = $2 AND owner_refused_at IS NULL`,
		tenantID.String(), id.String())
	if err != nil {
		return false, fmt.Errorf("mark the owner of an automation as refused: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ClearOwnerRefused implements automation.OwnerRefusalMarker.
func (r *AutomationRepository) ClearOwnerRefused(ctx context.Context, tenantID, id shared.ID) error {
	if _, err := r.db.ExecContext(ctx,
		`UPDATE automations SET owner_refused_at = NULL WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String()); err != nil {
		return fmt.Errorf("clear the refused owner of an automation: %w", err)
	}
	return nil
}

// aiRefusedAutomations selects the live automations that ask the AI and whose
// owner may not: no active member, or without findings:write or
// ai:work:assign. One rule for the operator's count and for the console's
// organization list; the caller puts its SELECT in front. write and ask are the
// placeholder numbers of the two values of aiRefusedAutomationArgs.
func aiRefusedAutomations(write, ask int) string {
	return fmt.Sprintf(`
		FROM automations a
		JOIN automation_versions v ON v.id = a.published_version_id AND v.tenant_id = a.tenant_id
		WHERE a.is_active AND a.mode = 'live'
		  AND v.definition @> '{"nodes":[{"config":{"action_type":"trigger_ai_triage"}}]}'
		  AND NOT EXISTS (
		      SELECT 1 FROM tenant_members m
		      JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		      WHERE m.tenant_id = a.tenant_id AND m.user_id = a.created_by AND m.status = 'active'
		        AND (ver.role IN ('owner', 'admin') OR (
		            EXISTS (SELECT 1 FROM v_user_role_grants ur
		                    JOIN role_permissions rp ON rp.role_id = ur.role_id
		                    JOIN permissions p ON p.id = rp.permission_id AND p.is_active
		                    WHERE ur.tenant_id = a.tenant_id AND ur.user_id = a.created_by
		                      AND rp.permission_id = ANY($%d::text[]))
		            AND EXISTS (SELECT 1 FROM v_user_role_grants ur
		                    JOIN role_permissions rp ON rp.role_id = ur.role_id
		                    JOIN permissions p ON p.id = rp.permission_id AND p.is_active
		                    WHERE ur.tenant_id = a.tenant_id AND ur.user_id = a.created_by
		                      AND rp.permission_id = ANY($%d::text[])))))`, write, ask)
}

// aiRefusedAutomationArgs are the stored spellings of the two permissions an
// owner needs, in the order aiRefusedAutomations takes their placeholders.
func aiRefusedAutomationArgs() []any {
	return []any{
		pq.Array(aiperm.Spellings(permission.FindingsWrite.String())),
		pq.Array(aiperm.Spellings(permission.AITriageTrigger.String())),
	}
}

// CountAIAutomationsRefused counts the live automations of the whole installation that
// ask the AI and whose owner may not: no active member, or without findings:write or
// ai:work:assign. For the operator's checks; it returns a number and no names.
func CountAIAutomationsRefused(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*)`+aiRefusedAutomations(1, 2), aiRefusedAutomationArgs()...).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count automations whose owner may not ask the AI: %w", err)
	}
	return n, nil
}

// SetOwner implements automation.OwnerSetter.
func (r *AutomationRepository) SetOwner(ctx context.Context, tenantID, id, ownerID shared.ID) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE automations SET created_by = $3, owner_refused_at = NULL, updated_at = NOW() WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String(), ownerID.String())
	if err != nil {
		return fmt.Errorf("failed to set workflow owner: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return shared.ErrNotFound
	}
	return nil
}
