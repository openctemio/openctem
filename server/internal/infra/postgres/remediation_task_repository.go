package postgres

// Remediation actions, tasks, members and the task timeline
// (docs/rfcs/RFC-098-remediation-tasks.md). Every statement carries the
// tenant; member reads join findings on the same tenant.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// RemediationTaskRepository stores remediation actions and tasks.
type RemediationTaskRepository struct {
	db *DB
}

// NewRemediationTaskRepository creates the repository.
func NewRemediationTaskRepository(db *DB) *RemediationTaskRepository {
	return &RemediationTaskRepository{db: db}
}

// FindingRiskPointsSQL is the risk weight of one finding "f": its priority
// class (P0 8, P1 4, P2 2, P3 1), or its severity when it has no class
// (critical 4, high 2, medium and low 1). A task's or a suggestion's risk
// reduced is the sum over its open members.
// FindingDisplayTitleSQL is the list-safe display title of a finding (alias f):
// findings.title is nullable, and message is never a fallback because a
// secret finding's message can quote the secret.
const FindingDisplayTitleSQL = `COALESCE(NULLIF(f.title, ''), NULLIF(f.rule_name, ''), NULLIF(f.rule_id, ''), '')`

const FindingRiskPointsSQL = `(CASE f.priority_class
	WHEN 'P0' THEN 8 WHEN 'P1' THEN 4 WHEN 'P2' THEN 2 WHEN 'P3' THEN 1
	ELSE CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 2 WHEN 'medium' THEN 1 WHEN 'low' THEN 1 ELSE 0 END
	END)`

// verifiedFixedSQL: a finding resolved as fixed with proof of the fix (a
// covered scan, a retest, or a reviewer holding findings:verify). Gone
// without a fix (obsolete), mitigated, or closed on a claim alone is not
// verified fixed.
const verifiedFixedSQL = `(f.status = 'resolved' AND f.closure_reason = 'fixed' AND f.verification IN ('covered_scan', 'retest', 'security_review'))`

func closedStatusArray() pq.StringArray {
	return pq.StringArray(statusStrings(vulnerability.ClosedFindingStatuses()))
}

// fixAppliedStatuses are claimed fixed and await verification.
var fixAppliedStatuses = pq.StringArray{string(vulnerability.FindingStatusFixApplied)}

const taskSelectCols = `t.id, t.tenant_id, t.action_id, a.action_key, a.kind, a.title, t.campaign_id,
	t.title, t.description, t.assignee_user_id, t.assignee_group_id,
	t.manual_state, t.manual_state_note, t.state, t.deadline, t.deadline_source, t.manual_deadline,
	t.member_count, t.open_count, t.in_progress_count, t.fix_applied_count, t.closed_count,
	t.verified_count, t.related_count, t.risk_points, t.regression_of, t.archived_at, t.archived_note,
	t.closed_at, t.version, t.created_by, t.created_at, t.updated_at`

const taskFrom = ` FROM remediation_tasks t
	JOIN remediation_actions a ON a.id = t.action_id AND a.tenant_id = t.tenant_id`

func rtNullID(s sql.NullString) *shared.ID {
	if !s.Valid {
		return nil
	}
	id, err := shared.IDFromString(s.String)
	if err != nil {
		return nil
	}
	return &id
}

func rtTimePtr(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}

func idArg(id *shared.ID) any {
	if id == nil {
		return nil
	}
	return id.String()
}

func timeArg(t *time.Time) any {
	if t == nil {
		return nil
	}
	return *t
}

func scanTask(scan func(dest ...any) error) (*remediation.Task, error) {
	var (
		t                                         remediation.Task
		id, tenantID, actionID                    string
		campaignID, assigneeUser, assigneeGroup   sql.NullString
		manualState, deadlineSource               sql.NullString
		state                                     string
		deadline, manualDeadline, archivedAt      sql.NullTime
		closedAt                                  sql.NullTime
		regressionOf, createdBy                   sql.NullString
		member, open, inProg, fixApp, closed, ver int
		related, risk                             int
	)
	if err := scan(&id, &tenantID, &actionID, &t.ActionKey, &t.ActionKind, &t.ActionTitle, &campaignID,
		&t.Title, &t.Description, &assigneeUser, &assigneeGroup,
		&manualState, &t.ManualStateNote, &state, &deadline, &deadlineSource, &manualDeadline,
		&member, &open, &inProg, &fixApp, &closed, &ver, &related, &risk, &regressionOf, &archivedAt, &t.ArchivedNote,
		&closedAt, &t.Version, &createdBy, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return nil, err
	}
	var err error
	if t.ID, err = shared.IDFromString(id); err != nil {
		return nil, fmt.Errorf("scan task id: %w", err)
	}
	if t.TenantID, err = shared.IDFromString(tenantID); err != nil {
		return nil, fmt.Errorf("scan task tenant: %w", err)
	}
	if t.ActionID, err = shared.IDFromString(actionID); err != nil {
		return nil, fmt.Errorf("scan task action: %w", err)
	}
	t.CampaignID = rtNullID(campaignID)
	t.AssigneeUserID = rtNullID(assigneeUser)
	t.AssigneeGroupID = rtNullID(assigneeGroup)
	if manualState.Valid {
		ms := remediation.ManualState(manualState.String)
		t.ManualState = &ms
	}
	t.State = remediation.TaskState(state)
	t.Deadline = rtTimePtr(deadline)
	if deadlineSource.Valid {
		ds := remediation.DeadlineSource(deadlineSource.String)
		t.DeadlineSource = &ds
	}
	t.ManualDeadline = rtTimePtr(manualDeadline)
	t.Counts = remediation.TaskCounts{Total: member, Open: open, InProgress: inProg, FixApplied: fixApp,
		Closed: closed, Verified: ver, Related: related, RiskPoints: risk}
	t.RegressionOf = rtNullID(regressionOf)
	t.ArchivedAt = rtTimePtr(archivedAt)
	t.ClosedAt = rtTimePtr(closedAt)
	t.CreatedBy = rtNullID(createdBy)
	return &t, nil
}

// GetTask returns a task of the tenant.
func (r *RemediationTaskRepository) GetTask(ctx context.Context, tenantID, taskID shared.ID) (*remediation.Task, error) {
	q := `SELECT ` + taskSelectCols + taskFrom + ` WHERE t.tenant_id = $1 AND t.id = $2`
	t, err := scanTask(r.db.QueryRowContext(ctx, q, tenantID.String(), taskID.String()).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, remediation.ErrTaskNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get remediation task: %w", err)
	}
	return t, nil
}

// IsTaskAssignee reports whether userID is the assignee of the task or a
// current member of its active team.
func (r *RemediationTaskRepository) IsTaskAssignee(ctx context.Context, tenantID, taskID, userID shared.ID) (bool, error) {
	const q = `SELECT EXISTS (
		SELECT 1 FROM remediation_tasks t
		WHERE t.tenant_id = $1 AND t.id = $2 AND (t.assignee_user_id = $3 OR EXISTS (
			SELECT 1 FROM groups g JOIN group_members gm ON gm.group_id = g.id
			WHERE g.id = t.assignee_group_id AND g.tenant_id = t.tenant_id AND g.is_active AND gm.user_id = $3
			    AND (gm.expires_at IS NULL OR gm.expires_at > now()))))`
	var ok bool
	if err := r.db.QueryRowContext(ctx, q, tenantID.String(), taskID.String(), userID.String()).Scan(&ok); err != nil {
		return false, fmt.Errorf("check task assignee: %w", err)
	}
	return ok, nil
}

// GetAction returns an action of the tenant.
func (r *RemediationTaskRepository) GetAction(ctx context.Context, tenantID, actionID shared.ID) (*remediation.Action, error) {
	const q = `SELECT id, tenant_id, action_key, kind, title, fix_spec, origin, auto_join, created_by, created_at, updated_at
		FROM remediation_actions WHERE tenant_id = $1 AND id = $2`
	var (
		a               remediation.Action
		id, tid, origin string
		spec            []byte
		createdBy       sql.NullString
	)
	err := r.db.QueryRowContext(ctx, q, tenantID.String(), actionID.String()).Scan(
		&id, &tid, &a.Key, &a.Kind, &a.Title, &spec, &origin, &a.AutoJoin, &createdBy, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: remediation action not found", shared.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("get remediation action: %w", err)
	}
	a.ID, _ = shared.IDFromString(id)
	a.TenantID, _ = shared.IDFromString(tid)
	a.Origin = remediation.ActionOrigin(origin)
	a.CreatedBy = rtNullID(createdBy)
	_ = json.Unmarshal(spec, &a.FixSpec)
	return &a, nil
}

// pentestVisibilityCond is the findings list's pentest member rule for the
// finding row under alias, for the viewer recorded in ctx (the one rule in
// vulnerability.FindingMemberVisibilitySQL): a pentest finding only for the
// members of its campaign, no draft or in-review one for the client role.
// tenantExpr is a SQL expression for the tenant. It is "TRUE" for an
// administrator and for a call that is not on behalf of a user (the
// background recompute), so only the read paths of a person narrow by it.
func pentestVisibilityCond(ctx context.Context, alias, tenantExpr string) string {
	v, ok := shared.FindingViewerOf(ctx)
	if !ok || v.Admin {
		return sqlTrue
	}
	return vulnerability.FindingMemberVisibilitySQL(alias, tenantExpr, "'"+v.UserID.String()+"'::uuid")
}

// taskClientCond is the condition that the viewer recorded in ctx reads task t
// as a pentest campaign's client.
func taskClientCond(ctx context.Context) string {
	v, ok := shared.FindingViewerOf(ctx)
	if !ok || v.Admin {
		return sqlFalse
	}
	return clientTaskSQL("t.id", "t.tenant_id", "'"+v.UserID.String()+"'::uuid")
}

// seenMembersSQL is the common table "seen": the member rows of the tenant's
// tasks ($1) whose finding the reader may see (memberFindingCond), active or
// held by a canceled task. A list statement reads it once, so the access
// condition is checked once per member row and not once per task and member.
// "" for a reader who sees every finding.
func seenMembersSQL(scope *shared.DataScope, visible string, args []any) (string, []any) {
	if scope == nil && (visible == "" || visible == sqlTrue) {
		return "", args
	}
	cond, args := memberFindingCond(scope, visible, args)
	return `seen (tenant_id, task_id, finding_id, role, left_at) AS MATERIALIZED (
			SELECT sm.tenant_id, sm.task_id, sm.finding_id, sm.role, sm.left_at
			FROM remediation_task_members sm
			JOIN findings sf ON sf.id = sm.finding_id AND sf.tenant_id = sm.tenant_id
			WHERE sm.tenant_id = $1 AND (sm.left_at IS NULL OR (` + canceledHeldSQL("sm") + `)) AND ` + cond + `)`, args
}

// taskListWhere builds the WHERE clause of a task list and the common table
// it reads ("" or seenMembersSQL, to be named in the statement's WITH).
// visible is the pentest visibility condition over the member finding alias
// "sf" with the tenant in $1 ("" or "TRUE" for none). client is the condition that the reader sees the task as a
// pentest campaign's client (taskClientCond): the via filter leaves those out.
func taskListWhere(tenantID shared.ID, f remediation.TaskFilter, visible, client string) (seen, where string, _ []any) {
	args := []any{tenantID.String()}
	conds := []string{"t.tenant_id = $1"}
	next := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	// members is where the conditions below read the member rows: every row,
	// or the ones the reader may see.
	seen, args = seenMembersSQL(f.Scope, visible, args)
	members := "remediation_task_members"
	if seen != "" {
		members = "seen"
	}
	if len(f.States) > 0 {
		ss := make([]string, len(f.States))
		for i, s := range f.States {
			ss[i] = string(s)
		}
		conds = append(conds, "t.state = ANY("+next(pq.StringArray(ss))+"::text[])")
	}
	if f.AssigneeID != nil {
		p := next(f.AssigneeID.String())
		if f.Mine {
			conds = append(conds, "(t.assignee_user_id = "+p+" OR t.assignee_group_id IN (SELECT gm.group_id FROM group_members gm JOIN groups g ON g.id = gm.group_id AND g.tenant_id = t.tenant_id WHERE gm.user_id = "+p+"))")
		} else {
			conds = append(conds, "t.assignee_user_id = "+p)
		}
	}
	if f.GroupID != nil {
		conds = append(conds, "t.assignee_group_id = "+next(f.GroupID.String()))
	}
	if f.ActionID != nil {
		conds = append(conds, "t.action_id = "+next(f.ActionID.String()))
	}
	if f.ActionKind != "" {
		conds = append(conds, "a.kind = "+next(f.ActionKind))
	}
	if f.CampaignID != nil {
		conds = append(conds, "t.campaign_id = "+next(f.CampaignID.String()))
	}
	if f.NoCampaign {
		conds = append(conds, "t.campaign_id IS NULL")
	}
	if f.FindingID != nil {
		// Under a data scope the finding itself must be in scope: otherwise
		// the filter answers, for a finding the caller cannot see, which of
		// their visible tasks hold it.
		p := next(f.FindingID.String())
		scoped, scopeJoin := "", ""
		if f.Scope != nil {
			cond, scoped2 := taskViewScopeCond("ff.asset_id", "ff.id", f.Scope, args)
			args = scoped2
			scopeJoin = " JOIN findings ff ON ff.id = fm.finding_id AND ff.tenant_id = fm.tenant_id"
			scoped = " AND " + cond
		}
		conds = append(conds, "EXISTS (SELECT 1 FROM remediation_task_members fm"+scopeJoin+" WHERE fm.tenant_id = t.tenant_id AND fm.task_id = t.id AND fm.left_at IS NULL AND fm.finding_id = "+p+scoped+")")
	}
	if f.View != "" {
		states := f.View.States()
		ss := make([]string, 0, len(states))
		for _, s := range states {
			ss = append(ss, string(s))
		}
		conds = append(conds, "t.state = ANY("+next(pq.StringArray(ss))+"::text[])")
	}
	switch {
	case f.View == remediation.TaskViewDecide || f.Unassigned:
		conds = append(conds, "t.assignee_user_id IS NULL AND t.assignee_group_id IS NULL")
	case f.View == remediation.TaskViewDoing:
		conds = append(conds, "(t.assignee_user_id IS NOT NULL OR t.assignee_group_id IS NOT NULL)")
	}
	if len(f.Sources) > 0 {
		p := next(pq.StringArray(f.Sources))
		in := "t.id IN (SELECT sm.task_id FROM " + members + " sm " +
			"JOIN findings sf ON sf.id = sm.finding_id AND sf.tenant_id = sm.tenant_id " +
			"WHERE sm.tenant_id = $1 AND sm.left_at IS NULL AND sf.source = ANY(" + p + "::text[]))"
		if seen != "" {
			// IS TRUE keeps the set from being joined: it is built once.
			in = "(" + in + ") IS TRUE"
		}
		conds = append(conds, in)
	}
	if f.Overdue {
		var cond string
		cond, args = overdueCond(seen != "", args)
		conds = append(conds, cond)
	}
	if s := strings.TrimSpace(f.Search); s != "" {
		p := next("%" + escapeLikePattern(s) + "%")
		match := "t.title ILIKE " + p + " OR a.title ILIKE " + p
		if f.SearchPlaces {
			// Each arm of the union reads its own trigram index.
			match += " OR t.id IN (SELECT sm.task_id FROM (" +
				"SELECT id FROM findings WHERE tenant_id = $1 AND file_path ILIKE " + p +
				" UNION SELECT id FROM findings WHERE tenant_id = $1 AND cve_id ILIKE " + p +
				" UNION SELECT pf.id FROM assets pa JOIN findings pf ON pf.asset_id = pa.id AND pf.tenant_id = pa.tenant_id" +
				" WHERE pa.tenant_id = $1 AND pa.name ILIKE " + p + ") hit" +
				" JOIN " + members + " sm ON sm.finding_id = hit.id AND sm.tenant_id = $1 AND sm.left_at IS NULL)"
		}
		conds = append(conds, "("+match+")")
	}
	if f.Via != "" {
		p := next(f.Via)
		conds = append(conds, "("+vialabel.MatchSQL("t.via_id", "$1", p)+
			" OR t.id IN (SELECT ve.task_id FROM remediation_task_events ve WHERE ve.tenant_id = $1 AND "+vialabel.MatchSQL("ve.via_id", "$1", p)+"))",
			"NOT "+client)
	}
	if seen != "" {
		// taskVisibleCond over the rows already checked: a held row is the
		// only kind in "seen" that has left.
		conds = append(conds, "((t.id IN (SELECT sm.task_id FROM seen sm WHERE sm.left_at IS NULL)) IS TRUE"+
			" OR (t.state = 'canceled' AND t.id IN (SELECT sm.task_id FROM seen sm WHERE sm.left_at IS NOT NULL)))")
	}
	return seen, strings.Join(conds, " AND "), args
}

// taskVisibleCond is the condition that the reader sees task t: through a
// member in their data scope (taskViewScopeCond) that passes the pentest
// member rule (visible, over the member finding alias "sf"; "" or "TRUE" for
// none). A canceled task is seen through the findings it held. "TRUE" when
// neither applies. The campaign summaries (Summaries) use it; the task list
// (taskListWhere) applies the same rule over seenMembersSQL, so a headline
// count equals the total of the list it opens.
func taskVisibleCond(scope *shared.DataScope, visible string, args []any) (string, []any) {
	if scope == nil && (visible == "" || visible == sqlTrue) {
		return sqlTrue, args
	}
	memberConds := []string{"sm.tenant_id = t.tenant_id", "sm.task_id = t.id",
		"(sm.left_at IS NULL OR (t.state = 'canceled' AND " + canceledHeldSQL("sm") + "))"}
	if scope != nil {
		var cond string
		cond, args = taskViewScopeCond("sf.asset_id", "sf.id", scope, args)
		memberConds = append(memberConds, cond)
	}
	if visible != "" {
		memberConds = append(memberConds, visible)
	}
	return `EXISTS (SELECT 1 FROM remediation_task_members sm
			JOIN findings sf ON sf.id = sm.finding_id AND sf.tenant_id = sm.tenant_id
			WHERE ` + strings.Join(memberConds, " AND ") + `)`, args
}

// memberFindingCond is what a reader may see of the member finding "sf":
// their data scope and the pentest member rule.
func memberFindingCond(scope *shared.DataScope, visible string, args []any) (string, []any) {
	cond, args := taskViewScopeCond("sf.asset_id", "sf.id", scope, args)
	if visible != "" && visible != sqlTrue {
		cond += " AND " + visible
	}
	return cond, args
}

// overdueCond is "task t is past its deadline" as the reader sees it. The
// stored deadline covers every member, so a reader who may not see them all
// (restricted: "seen" holds their rows), or a task holding a finding of an
// out-of-scope asset, is answered from the findings that count (and the task's
// own and campaign deadlines), like the deadline the urgency order uses.
func overdueCond(restricted bool, args []any) (string, []any) {
	const stored = "t.deadline IS NOT NULL AND t.deadline < NOW()"
	args = append(args, closedStatusArray())
	closed := fmt.Sprintf("$%d", len(args))
	late := "sm.tenant_id = $1 AND sm.left_at IS NULL AND sm.role = 'primary'" +
		" AND sf.status <> ALL(" + closed + "::text[]) AND sf.sla_deadline < NOW() AND NOT sf.asset_out_of_scope"
	const join = " sm JOIN findings sf ON sf.id = sm.finding_id AND sf.tenant_id = sm.tenant_id WHERE "
	// everyFinding is the stored figure being right for this reader: they see
	// every finding and the task holds none of an out-of-scope asset ($1 is
	// the tenant).
	everyFinding := sqlFalse
	member := "EXISTS (SELECT 1 FROM remediation_task_members" + join + "sm.task_id = t.id AND " + late + ")"
	if restricted {
		member = "t.id IN (SELECT sm.task_id FROM seen" + join + late + ")"
	} else {
		everyFinding = "NOT EXISTS (SELECT 1 FROM remediation_task_members om" +
			" JOIN findings oos ON oos.id = om.finding_id AND oos.tenant_id = om.tenant_id" +
			" WHERE oos.tenant_id = $1 AND oos.asset_out_of_scope AND om.task_id = t.id AND om.left_at IS NULL)"
	}
	return stored + " AND (t.deadline_source = '" + string(remediation.DeadlineSourceCampaign) + "' OR t.manual_deadline < NOW()" +
		" OR " + everyFinding + " OR " + member + ")", args
}

func taskOrderBy(s remediation.TaskSort) string {
	switch s {
	case remediation.TaskSortRisk:
		return "t.risk_points DESC, t.deadline ASC NULLS LAST, t.id"
	case remediation.TaskSortUpdated:
		return "t.updated_at DESC, t.id"
	case remediation.TaskSortCreated:
		return "t.created_at DESC, t.id"
	default:
		return "t.deadline ASC NULLS LAST, t.risk_points DESC, t.id"
	}
}

// withSQL is the WITH clause of the common tables that are not "".
func withSQL(tables ...string) string {
	tables = slices.DeleteFunc(tables, func(t string) bool { return t == "" })
	if len(tables) == 0 {
		return ""
	}
	return "WITH " + strings.Join(tables, ", ") + " "
}

// CountTasks counts what ListTasks lists for the same filter (its total).
func (r *RemediationTaskRepository) CountTasks(ctx context.Context, tenantID shared.ID, f remediation.TaskFilter) (int64, error) {
	seen, where, args := taskListWhere(tenantID, f, pentestVisibilityCond(ctx, "sf", "$1"), taskClientCond(ctx))
	var total int64
	if err := r.db.QueryRowContext(ctx, withSQL(seen)+`SELECT COUNT(*)`+taskFrom+` WHERE `+where, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("count remediation tasks: %w", err)
	}
	return total, nil
}

// ListTasks lists the tenant's tasks.
func (r *RemediationTaskRepository) ListTasks(ctx context.Context, tenantID shared.ID, f remediation.TaskFilter, page pagination.Pagination) (pagination.Result[*remediation.Task], error) {
	total, err := r.CountTasks(ctx, tenantID, f)
	if err != nil {
		return pagination.Result[*remediation.Task]{}, err
	}
	if f.Sort == remediation.TaskSortUrgency {
		out, err := r.listByUrgency(ctx, tenantID, f, page)
		if err != nil {
			return pagination.Result[*remediation.Task]{}, err
		}
		return pagination.NewResult(out, total, page), nil
	}
	seen, where, args := taskListWhere(tenantID, f, pentestVisibilityCond(ctx, "sf", "$1"), taskClientCond(ctx))
	q := withSQL(seen) + `SELECT ` + taskSelectCols + taskFrom + ` WHERE ` + where + ` ORDER BY ` + taskOrderBy(f.Sort) +
		fmt.Sprintf(` LIMIT %d OFFSET %d`, page.Limit(), page.Offset())
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return pagination.Result[*remediation.Task]{}, fmt.Errorf("list remediation tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]*remediation.Task, 0)
	for rows.Next() {
		t, err := scanTask(rows.Scan)
		if err != nil {
			return pagination.Result[*remediation.Task]{}, fmt.Errorf("scan remediation task: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return pagination.Result[*remediation.Task]{}, fmt.Errorf("list remediation tasks: %w", err)
	}
	return pagination.NewResult(out, total, page), nil
}

// PentestFindingIDs returns the tenant's findings among ids whose source is
// pentest.
func (r *RemediationTaskRepository) PentestFindingIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]shared.ID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id FROM findings WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND source = 'pentest'`,
		tenantID.String(), pq.Array(rtIDStrings(ids)))
	if err != nil {
		return nil, fmt.Errorf("read pentest findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("read pentest findings: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// FindingStatuses returns the status of each of the tenant's findings among
// ids; an id of another tenant or of no finding is absent.
func (r *RemediationTaskRepository) FindingStatuses(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]string, error) {
	out := make(map[shared.ID]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id, status FROM findings WHERE tenant_id = $1 AND id = ANY($2::uuid[])`,
		tenantID.String(), pq.Array(rtIDStrings(ids)))
	if err != nil {
		return nil, fmt.Errorf("read finding statuses: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id shared.ID
		var st string
		if err := rows.Scan(&id, &st); err != nil {
			return nil, fmt.Errorf("read finding statuses: %w", err)
		}
		out[id] = st
	}
	return out, rows.Err()
}

func rtIDStrings(ids []shared.ID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

// CreateTask stores a task with its members in one transaction: the action
// (created or reused by key), the task, the members, the "created" timeline
// entry and a timeline entry on every member finding. A finding that is
// already the primary member of another active task refuses the whole
// create with a FindingsInOtherTaskError unless rec.Conflicts resolves it
// (claimFindingsInTx).
func (r *RemediationTaskRepository) CreateTask(ctx context.Context, rec *remediation.NewTaskRecord) error {
	return retryWriteConflict(ctx, func() error {
		// A run fills in the record (the action's id, the members kept), so
		// each run gets its own copy of what the caller asked for.
		run := *rec
		run.EventData = maps.Clone(rec.EventData)
		if err := r.createTaskOnce(ctx, &run); err != nil {
			return err
		}
		*rec = run
		return nil
	})
}

// createTaskOnce is one run of CreateTask.
func (r *RemediationTaskRepository) createTaskOnce(ctx context.Context, rec *remediation.NewTaskRecord) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin create task: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	tenant := rec.Task.TenantID.String()
	if rec.Action.ID.IsZero() {
		spec, merr := json.Marshal(rec.Action.FixSpec)
		if merr != nil || rec.Action.FixSpec == nil {
			spec = []byte("{}")
		}
		var id string
		err = tx.QueryRowContext(ctx, `
			INSERT INTO remediation_actions (tenant_id, action_key, kind, title, fix_spec, origin, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id, action_key) DO UPDATE SET updated_at = remediation_actions.updated_at
			RETURNING id`,
			tenant, rec.Action.Key, rec.Action.Kind, rec.Action.Title, spec, string(rec.Action.Origin), idArg(rec.Action.CreatedBy)).Scan(&id)
		if err != nil {
			return fmt.Errorf("create remediation action: %w", err)
		}
		if rec.Action.ID, err = shared.IDFromString(id); err != nil {
			return fmt.Errorf("create remediation action: %w", err)
		}
	}
	rec.Task.ActionID = rec.Action.ID
	if rec.OneActive {
		// The upsert above holds the action row until this transaction ends,
		// so a concurrent creator of the same action waits here and then sees
		// the winner's task.
		var active bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM remediation_tasks
			                WHERE tenant_id = $1 AND action_id = $2 AND state IN ('open', 'in_progress'))`,
			tenant, rec.Action.ID.String()).Scan(&active); err != nil {
			return fmt.Errorf("check active task: %w", err)
		}
		if active {
			return remediation.ErrActiveTaskExists
		}
	}

	t := &rec.Task
	claim, err := r.claimFindingsInTx(ctx, tx, claimInput{tenantID: t.TenantID, ids: rec.Members, alsoLock: rec.Related,
		res: rec.Conflicts, into: func(shared.ID) claimTarget { return claimTarget{id: t.ID, title: t.Title} }, actor: rec.ActorID})
	if err != nil {
		return err
	}
	members := claim.keep(rec.Members)
	if len(members) == 0 {
		return remediation.ErrNoFindingLeft
	}
	rec.Members = members
	rec.Claimed = claim.report
	rec.Claimed.Skipped = claim.skippedIDs()
	_, err = tx.ExecContext(ctx, `
		INSERT INTO remediation_tasks (id, tenant_id, action_id, campaign_id, title, description,
			assignee_user_id, assignee_group_id, manual_deadline, regression_of, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		t.ID.String(), tenant, t.ActionID.String(), idArg(t.CampaignID), t.Title, t.Description,
		idArg(t.AssigneeUserID), idArg(t.AssigneeGroupID), timeArg(t.ManualDeadline), idArg(t.RegressionOf), idArg(t.CreatedBy))
	if err != nil {
		return fmt.Errorf("create remediation task: %w", err)
	}
	if err := insertMembersInTx(ctx, tx, t, rec.Members, remediation.MemberRolePrimary, rec.Source, rec.ActorID); err != nil {
		return err
	}
	if err := insertMembersInTx(ctx, tx, t, rec.Related, remediation.MemberRoleRelated, rec.Source, rec.ActorID); err != nil {
		return err
	}
	if err := recordClaimMovesInTx(ctx, tx, t.TenantID, rec.Claimed, rec.ActorID); err != nil {
		return err
	}
	if rec.Query != nil {
		if err := insertTaskQueryInTx(ctx, tx, t, rec.Query); err != nil {
			return err
		}
	}
	data := rec.EventData
	if data == nil {
		data = map[string]any{}
	}
	data["members"] = len(rec.Members)
	data["related"] = len(rec.Related)
	if err := insertTaskEventInTx(ctx, tx, t.TenantID, t.ID, remediation.TaskEventCreated, rec.ActorID, data); err != nil {
		return err
	}
	if err := r.recomputeInTx(ctx, tx, t.TenantID, []shared.ID{t.ID}, rec.ActorID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit create task: %w", err)
	}
	return nil
}

// ActiveTaskByActionKey returns the newest task of the action with this key
// that is not finished (done or canceled), or nil when there is none. A task on
// hold keeps what is added to it; one waiting to be verified goes back to in
// progress when a finding joins it (the derived state).
func (r *RemediationTaskRepository) ActiveTaskByActionKey(ctx context.Context, tenantID shared.ID, actionKey string) (*remediation.Task, error) {
	q := `SELECT ` + taskSelectCols + taskFrom + `
		WHERE t.tenant_id = $1 AND a.action_key = $2 AND t.state IN ('open', 'in_progress', 'on_hold', 'verifying')
		ORDER BY t.created_at DESC LIMIT 1`
	t, err := scanTask(r.db.QueryRowContext(ctx, q, tenantID.String(), actionKey).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find active task by action key: %w", err)
	}
	return t, nil
}

// lockFindingsInTx locks the findings' rows in the global lock order of
// findings (finding_lock_order.go), so operations on overlapping findings, the
// ingest and the priority pass serialize instead of deadlocking. A transaction
// that needs several findings locks them all in one call.
func lockFindingsInTx(ctx context.Context, tx *sql.Tx, tenantID shared.ID, ids []shared.ID) error {
	if len(ids) == 0 {
		return nil
	}
	return lockFindingRows(ctx, tx, tenantID.String(), rtIDStrings(ids))
}

// queryIDsInTx runs a statement that returns one id column and collects the
// ids (the rows are fully read and closed before the next statement).
func queryIDsInTx(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]shared.ID, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// insertMembersInTx adds members (skipping a finding already active in the
// task, except that a related link added as primary becomes primary) and
// writes a timeline entry on each finding that joined.
func insertMembersInTx(ctx context.Context, tx *sql.Tx, t *remediation.Task, ids []shared.ID, role remediation.MemberRole, src remediation.JoinSource, actor *shared.ID) error {
	if len(ids) == 0 {
		return nil
	}
	joined, err := queryIDsInTx(ctx, tx, `
		INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source, joined_by)
		SELECT $1, $2, f.id, $4, $5, $6 FROM findings f
		WHERE f.tenant_id = $1 AND f.id = ANY($3::uuid[])
		ON CONFLICT (task_id, finding_id) WHERE left_at IS NULL DO UPDATE SET role = 'primary'
			WHERE remediation_task_members.role = 'related' AND EXCLUDED.role = 'primary'
		RETURNING finding_id`,
		t.TenantID.String(), t.ID.String(), pq.Array(rtIDStrings(ids)), string(role), string(src), idArg(actor))
	if err != nil {
		if isUniqueViolation(err) {
			// A concurrent claim won the finding between the check and the
			// insert: the partial unique index decides.
			return &remediation.FindingsInOtherTaskError{FindingIDs: ids}
		}
		return fmt.Errorf("add task members: %w", err)
	}
	return insertFindingTaskActivityInTx(ctx, tx, t, joined, "joined", role, actor, nil)
}

// insertFindingTaskActivityInTx writes a remediation_task_changed entry on
// each finding's timeline.
func insertFindingTaskActivityInTx(ctx context.Context, tx *sql.Tx, t *remediation.Task, ids []shared.ID, op string, role remediation.MemberRole, actor *shared.ID, extra map[string]any) error {
	if len(ids) == 0 {
		return nil
	}
	changes := map[string]any{"task_id": t.ID.String(), "task_title": t.Title, "operation": op, "role": string(role)}
	for k, v := range extra {
		changes[k] = v
	}
	cj, err := json.Marshal(changes)
	if err != nil {
		return fmt.Errorf("encode task activity: %w", err)
	}
	actorType := "user"
	if actor == nil {
		actorType = "system"
	}
	msg := fmt.Sprintf("%s remediation task %q", strings.ToUpper(op[:1])+op[1:], t.Title)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes, source, message)
		SELECT $1, f.id, 'remediation_task_changed', $3, $4, $5, 'remediation', $6
		FROM findings f WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[])`,
		t.TenantID.String(), pq.Array(rtIDStrings(ids)), actorType, idArg(actor), cj, msg)
	if err != nil {
		return fmt.Errorf("write finding task activity: %w", err)
	}
	return nil
}

func insertTaskEventInTx(ctx context.Context, tx *sql.Tx, tenantID, taskID shared.ID, kind string, actor *shared.ID, data map[string]any) error {
	if data == nil {
		data = map[string]any{}
	}
	dj, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("encode task event: %w", err)
	}
	actorType := "user"
	if actor == nil {
		actorType = "system"
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO remediation_task_events (tenant_id, task_id, kind, actor_id, actor_type, data)
		VALUES ($1, $2, $3, $4, $5, $6)`, tenantID.String(), taskID.String(), kind, idArg(actor), actorType, dj)
	if err != nil {
		return fmt.Errorf("write task event: %w", err)
	}
	return nil
}

// releaseMembersInTx ends every active membership of a task and writes a
// timeline entry on each finding; it returns how many findings left.
func releaseMembersInTx(ctx context.Context, tx *sql.Tx, t *remediation.Task, reason remediation.LeftReason, actor *shared.ID) (int, error) {
	n := 0
	for _, role := range []remediation.MemberRole{remediation.MemberRolePrimary, remediation.MemberRoleRelated} {
		ids, err := queryIDsInTx(ctx, tx, `
			UPDATE remediation_task_members SET left_at = now(), left_reason = $3, left_by = $4
			WHERE tenant_id = $1 AND task_id = $2 AND left_at IS NULL AND role = $5
			RETURNING finding_id`,
			t.TenantID.String(), t.ID.String(), string(reason), idArg(actor), string(role))
		if err != nil {
			return 0, fmt.Errorf("release task members: %w", err)
		}
		if err := insertFindingTaskActivityInTx(ctx, tx, t, ids, "left", role, actor, map[string]any{"reason": string(reason)}); err != nil {
			return 0, err
		}
		n += len(ids)
	}
	return n, nil
}

// lockTaskInTx locks a task row and checks the caller's version.
func lockTaskInTx(ctx context.Context, tx *sql.Tx, tenantID, taskID shared.ID, expectedVersion int) (*remediation.Task, error) {
	q := `SELECT ` + taskSelectCols + taskFrom + ` WHERE t.tenant_id = $1 AND t.id = $2 FOR UPDATE OF t`
	t, err := scanTask(tx.QueryRowContext(ctx, q, tenantID.String(), taskID.String()).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, remediation.ErrTaskNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lock remediation task: %w", err)
	}
	if expectedVersion > 0 && t.Version != expectedVersion {
		return nil, remediation.ErrTaskVersionConflict
	}
	return t, nil
}

// AddMembers adds findings to a task (primary or related), checked against
// the caller's version of the task. Primary members are claimed: findings of
// another active task are refused, skipped or moved as the request says.
func (r *RemediationTaskRepository) AddMembers(ctx context.Context, req remediation.AddMembersRequest) (*remediation.Task, *remediation.ClaimReport, error) {
	var report *remediation.ClaimReport
	if err := retryWriteConflict(ctx, func() (err error) {
		report, err = r.addMembersOnce(ctx, req)
		return err
	}); err != nil {
		return nil, nil, err
	}
	got, err := r.GetTask(ctx, req.TenantID, req.TaskID)
	return got, report, err
}

// addMembersOnce is one run of AddMembers.
func (r *RemediationTaskRepository) addMembersOnce(ctx context.Context, req remediation.AddMembersRequest) (*remediation.ClaimReport, error) {
	tenantID, taskID := req.TenantID, req.TaskID
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin add members: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	t, err := lockTaskInTx(ctx, tx, tenantID, taskID, req.ExpectedVersion)
	if err != nil {
		return nil, err
	}
	if t.State.IsTerminal() {
		return nil, remediation.ErrTaskTerminal
	}
	ids := req.FindingIDs
	report := &remediation.ClaimReport{}
	if req.Role == remediation.MemberRolePrimary {
		claim, err := r.claimFindingsInTx(ctx, tx, claimInput{tenantID: tenantID, ids: ids, except: &taskID, res: req.Conflicts,
			into: func(shared.ID) claimTarget { return claimTarget{id: t.ID, title: t.Title} }, actor: req.ActorID})
		if err != nil {
			return nil, err
		}
		if ids = claim.keep(ids); len(ids) == 0 {
			return nil, remediation.ErrNoFindingLeft
		}
		*report = claim.report
		report.Skipped = claim.skippedIDs()
	} else if err := lockFindingsInTx(ctx, tx, tenantID, ids); err != nil {
		return nil, err
	}
	if err := insertMembersInTx(ctx, tx, t, ids, req.Role, req.Source, req.ActorID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE remediation_tasks SET version = version + 1, updated_at = now()
		WHERE tenant_id = $1 AND id = $2`, tenantID.String(), taskID.String()); err != nil {
		return nil, fmt.Errorf("bump task version: %w", err)
	}
	if err := insertTaskEventInTx(ctx, tx, tenantID, taskID, remediation.TaskEventMembersAdded, req.ActorID,
		map[string]any{"count": len(ids), "role": string(req.Role), "source": string(req.Source)}); err != nil {
		return nil, err
	}
	if err := recordClaimMovesInTx(ctx, tx, tenantID, *report, req.ActorID); err != nil {
		return nil, err
	}
	if err := r.recomputeInTx(ctx, tx, tenantID, []shared.ID{taskID}, req.ActorID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit add members: %w", err)
	}
	return report, nil
}

// UpdateTask applies changes to a task at the caller's version, records one
// "updated" (or "state_changed") timeline entry with the changed fields and
// recomputes the derived state. A terminal task refuses every change but
// none.
func (r *RemediationTaskRepository) UpdateTask(ctx context.Context, tenantID, taskID shared.ID, expectedVersion int, ch remediation.TaskChanges, actor *shared.ID, eventKind string, eventData map[string]any) (*remediation.Task, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin update task: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	t, err := lockTaskInTx(ctx, tx, tenantID, taskID, expectedVersion)
	if err != nil {
		return nil, err
	}
	if t.State.IsTerminal() {
		return nil, remediation.ErrTaskTerminal
	}
	sets := []string{"version = version + 1", "updated_at = now()"}
	args := []any{tenantID.String(), taskID.String()}
	set := func(col string, v any) {
		args = append(args, v)
		sets = append(sets, fmt.Sprintf("%s = $%d", col, len(args)))
	}
	if ch.Title != nil {
		set("title", *ch.Title)
	}
	if ch.Description != nil {
		set("description", *ch.Description)
	}
	if ch.AssigneeUserID != nil {
		set("assignee_user_id", idArg(*ch.AssigneeUserID))
	}
	if ch.AssigneeGroupID != nil {
		set("assignee_group_id", idArg(*ch.AssigneeGroupID))
	}
	if ch.ManualDeadline != nil {
		set("manual_deadline", timeArg(*ch.ManualDeadline))
	}
	if ch.CampaignID != nil {
		set("campaign_id", idArg(*ch.CampaignID))
	}
	if ch.ManualState != nil {
		var v any
		if *ch.ManualState != nil {
			v = string(**ch.ManualState)
		}
		set("manual_state", v)
	}
	if ch.ManualStateNote != nil {
		set("manual_state_note", *ch.ManualStateNote)
	}
	// The SET list holds fixed column names only; every value is a parameter.
	if _, err := tx.ExecContext(ctx, `UPDATE remediation_tasks SET `+strings.Join(sets, ", ")+ //nolint:gosec // G202: fixed column names, values bound

		` WHERE tenant_id = $1 AND id = $2`, args...); err != nil {
		return nil, fmt.Errorf("update remediation task: %w", err)
	}
	if ch.ManualState != nil && *ch.ManualState != nil && **ch.ManualState == remediation.ManualStateCanceled {
		// A canceled task lets its findings go: they may join another task.
		// The rows stay, with left_at set, as the task's history.
		released, rerr := releaseMembersInTx(ctx, tx, t, remediation.LeftReasonCanceled, actor)
		if rerr != nil {
			return nil, rerr
		}
		if eventData == nil {
			eventData = map[string]any{}
		}
		eventData["released"] = released
	}
	if err := insertTaskEventInTx(ctx, tx, tenantID, taskID, eventKind, actor, eventData); err != nil {
		return nil, err
	}
	if err := r.recomputeInTx(ctx, tx, tenantID, []shared.ID{taskID}, actor); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit update task: %w", err)
	}
	return r.GetTask(ctx, tenantID, taskID)
}

// canceledHeldSQL is "member row alias left its task when the task was
// canceled": the findings a canceled task held. They are no longer members
// (they may join another task), but a reader sees the canceled task through
// them, as they saw it before the cancel.
func canceledHeldSQL(alias string) string {
	return alias + ".left_at IS NOT NULL AND " + alias + ".left_reason = '" + string(remediation.LeftReasonCanceled) + "'"
}

// memberCountsSQL aggregates the active members of tasks; $1 tenant,
// $2 task ids, $3 closed statuses, $4 claimed-fixed statuses. scopeCond
// limits the members counted (TRUE for all). The last column counts, for a
// canceled task, the findings it held when it was canceled (TaskCounts.Held);
// every other column counts active members only.
func memberCountsSQL(scopeCond string) string {
	return `
		SELECT tm.task_id,
		       COUNT(*) FILTER (WHERE tm.left_at IS NULL AND tm.role = 'primary'),
		       COUNT(*) FILTER (WHERE tm.left_at IS NULL AND tm.role = 'primary' AND f.status = 'in_progress'),
		       COUNT(*) FILTER (WHERE tm.left_at IS NULL AND tm.role = 'primary' AND f.status = ANY($4::text[])),
		       COUNT(*) FILTER (WHERE tm.left_at IS NULL AND tm.role = 'primary' AND f.status = ANY($3::text[])),
		       COUNT(*) FILTER (WHERE tm.left_at IS NULL AND tm.role = 'primary' AND ` + verifiedFixedSQL + `),
		       COUNT(*) FILTER (WHERE tm.left_at IS NULL AND tm.role = 'related'),
		       COALESCE(SUM(` + FindingRiskPointsSQL + `) FILTER (WHERE tm.left_at IS NULL AND tm.role = 'primary' AND f.status <> ALL($3::text[])), 0),
		       MIN(f.sla_deadline) FILTER (WHERE tm.left_at IS NULL AND tm.role = 'primary' AND f.status <> ALL($3::text[])),
		       COUNT(*) FILTER (WHERE tm.left_at IS NOT NULL),
		       ` + signalCols("tm.left_at IS NULL AND tm.role = 'primary' AND f.status <> ALL($3::text[])") + `
		FROM remediation_task_members tm
		JOIN findings f ON f.id = tm.finding_id AND f.tenant_id = tm.tenant_id
		LEFT JOIN asset_repositories ar ON ar.asset_id = f.asset_id
		WHERE tm.tenant_id = $1 AND tm.task_id = ANY($2::uuid[])
		  AND (tm.left_at IS NULL OR (` + canceledHeldSQL("tm") + ` AND EXISTS (
		       SELECT 1 FROM remediation_tasks ct WHERE ct.tenant_id = tm.tenant_id AND ct.id = tm.task_id AND ct.state = 'canceled')))
		  AND ` + scopeCond + `
		GROUP BY tm.task_id`
}

type rowsQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func memberCounts(ctx context.Context, q rowsQuerier, tenantID shared.ID, taskIDs []shared.ID, scope *shared.DataScope, visible string) (map[shared.ID]remediation.TaskCounts, error) {
	args := []any{tenantID.String(), pq.Array(rtIDStrings(taskIDs)), closedStatusArray(), fixAppliedStatuses}
	cond, args := taskViewScopeCond("f.asset_id", "f.id", scope, args)
	if visible != "" {
		cond = cond + " AND " + visible
	}
	rows, err := q.QueryContext(ctx, memberCountsSQL(cond), args...)
	if err != nil {
		return nil, fmt.Errorf("count task members: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[shared.ID]remediation.TaskCounts, len(taskIDs))
	for rows.Next() {
		var (
			id shared.ID
			c  remediation.TaskCounts
			dl sql.NullTime
			sg remediation.TaskSignals
		)
		if err := rows.Scan(&id, &c.Total, &c.InProgress, &c.FixApplied, &c.Closed, &c.Verified, &c.Related, &c.RiskPoints, &dl, &c.Held,
			&sg.Rank, &sg.Exploited, &sg.PublicRepo); err != nil {
			return nil, fmt.Errorf("count task members: %w", err)
		}
		c.Open = c.Total - c.InProgress - c.FixApplied - c.Closed
		if c.Open < 0 {
			c.Open = 0
		}
		c.MemberDeadline = rtTimePtr(dl)
		c.Rank, c.Exploited, c.PublicRepo = sg.Rank, sg.Exploited, sg.PublicRepo
		out[id] = c
	}
	return out, rows.Err()
}

// ScopedCounts returns each task's member counters over the members in the
// scope only (what a restricted reader may see).
func (r *RemediationTaskRepository) ScopedCounts(ctx context.Context, tenantID shared.ID, taskIDs []shared.ID, scope *shared.DataScope) (map[shared.ID]remediation.TaskCounts, error) {
	if len(taskIDs) == 0 {
		return map[shared.ID]remediation.TaskCounts{}, nil
	}
	return memberCounts(ctx, r.db, tenantID, taskIDs, scope, pentestVisibilityCond(ctx, "f", "$1"))
}

type recomputeReportKey struct{}

// reportOf is the report the background reconcile asked a recompute to fill
// (nil for every other caller).
func reportOf(ctx context.Context) *remediation.RecomputeReport {
	rep, _ := ctx.Value(recomputeReportKey{}).(*remediation.RecomputeReport)
	return rep
}

// ReconcileTasks recomputes tasks as the platform and reports what changed.
// The report is only meaningful when the call succeeds (the whole recompute
// is one transaction).
func (r *RemediationTaskRepository) ReconcileTasks(ctx context.Context, tenantID shared.ID, taskIDs []shared.ID) (*remediation.RecomputeReport, error) {
	rep := &remediation.RecomputeReport{}
	if err := r.Recompute(context.WithValue(ctx, recomputeReportKey{}, rep), tenantID, taskIDs, nil); err != nil {
		return nil, err
	}
	return rep, nil
}

// Recompute derives the state, deadline and counters of the tenant's tasks
// from their members and stores what changed; a state change is recorded on
// the task's timeline (actor nil = the platform).
func (r *RemediationTaskRepository) Recompute(ctx context.Context, tenantID shared.ID, taskIDs []shared.ID, actor *shared.ID) error {
	if len(taskIDs) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin recompute: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := r.recomputeInTx(ctx, tx, tenantID, taskIDs, actor); err != nil {
		return err
	}
	return tx.Commit()
}

type taskDerivationInput struct {
	title    string
	manual   *remediation.ManualState
	archived bool
	manualDL *time.Time
	campDL   *time.Time
	state    remediation.TaskState
	closedAt *time.Time
}

// readDerivationInputs locks the tasks (so a background recompute and a
// person's change never interleave) and reads what their state derives from
// besides the members.
func readDerivationInputs(ctx context.Context, tx *sql.Tx, tenantID shared.ID, taskIDs []shared.ID) (map[shared.ID]taskDerivationInput, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT t.id, t.title, t.manual_state, t.archived_at IS NOT NULL, t.manual_deadline,
		       (c.due_date::timestamp AT TIME ZONE 'UTC') + interval '1 day' - interval '1 second',
		       t.state, t.closed_at
		FROM remediation_tasks t
		LEFT JOIN remediation_campaigns c ON c.id = t.campaign_id AND c.tenant_id = t.tenant_id
		     AND c.status IN ('draft', 'active')
		WHERE t.tenant_id = $1 AND t.id = ANY($2::uuid[])
		ORDER BY t.id
		FOR UPDATE OF t`,
		tenantID.String(), pq.Array(rtIDStrings(taskIDs)))
	if err != nil {
		return nil, fmt.Errorf("read tasks to recompute: %w", err)
	}
	defer func() { _ = rows.Close() }()
	inputs := map[shared.ID]taskDerivationInput{}
	for rows.Next() {
		var (
			id               shared.ID
			manual           sql.NullString
			in               taskDerivationInput
			manualDL, campDL sql.NullTime
			closedAt         sql.NullTime
			state            string
		)
		if err := rows.Scan(&id, &in.title, &manual, &in.archived, &manualDL, &campDL, &state, &closedAt); err != nil {
			return nil, fmt.Errorf("read tasks to recompute: %w", err)
		}
		if manual.Valid {
			ms := remediation.ManualState(manual.String)
			in.manual = &ms
		}
		in.manualDL, in.campDL = rtTimePtr(manualDL), rtTimePtr(campDL)
		in.state, in.closedAt = remediation.TaskState(state), rtTimePtr(closedAt)
		inputs[id] = in
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read tasks to recompute: %w", err)
	}
	return inputs, nil
}

func (r *RemediationTaskRepository) recomputeInTx(ctx context.Context, tx *sql.Tx, tenantID shared.ID, taskIDs []shared.ID, actor *shared.ID) error {
	counts, err := memberCounts(ctx, tx, tenantID, taskIDs, nil, "")
	if err != nil {
		return err
	}
	inputs, err := readDerivationInputs(ctx, tx, tenantID, taskIDs)
	if err != nil {
		return err
	}
	var regressions []shared.ID
	for id, in := range inputs {
		c := counts[id]
		if isRegression(in, c) {
			// A closed task is never reopened: its reopened findings move to
			// a new task linked to it, and it keeps its closed history.
			newID, err := r.regressInTx(ctx, tx, tenantID, id, actor)
			if err != nil {
				return err
			}
			regressions = append(regressions, newID)
			again, err := memberCounts(ctx, tx, tenantID, []shared.ID{id}, nil, "")
			if err != nil {
				return err
			}
			c = again[id]
		}
		state := remediation.DeriveState(in.manual, in.archived, c)
		dl, src := remediation.EffectiveDeadline(c.MemberDeadline, in.manualDL, in.campDL)
		if c.Total > 0 && c.Closed >= c.Total {
			// Nothing left to fix: no deadline.
			dl, src = nil, nil
		}
		closedAt := in.closedAt
		if state == remediation.TaskStateDone || state == remediation.TaskStateClosedUnverified {
			if closedAt == nil {
				now := time.Now().UTC()
				closedAt = &now
			}
		} else if state != remediation.TaskStateCanceled && state != remediation.TaskStateArchived {
			closedAt = nil
		}
		// A task with no member row has no counts: it has nothing open.
		rank := c.Rank
		if _, counted := counts[id]; !counted {
			rank = remediation.RankNothingOpen
		}
		var srcArg any
		if src != nil {
			srcArg = string(*src)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE remediation_tasks SET state = $3, deadline = $4, deadline_source = $5,
				member_count = $6, open_count = $7, in_progress_count = $8, fix_applied_count = $9,
				closed_count = $10, verified_count = $11, related_count = $12, risk_points = $13,
				closed_at = $14, recomputed_at = now(),
				top_priority = $15, exploited = $16, public_repo = $17
			WHERE tenant_id = $1 AND id = $2`,
			tenantID.String(), id.String(), string(state), timeArg(dl), srcArg,
			c.Total, c.Open, c.InProgress, c.FixApplied, c.Closed, c.Verified, c.Related, c.RiskPoints,
			timeArg(closedAt), rank, c.Exploited, c.PublicRepo); err != nil {
			return fmt.Errorf("store recomputed task: %w", err)
		}
		if state != in.state {
			if err := insertTaskEventInTx(ctx, tx, tenantID, id, remediation.TaskEventStateChanged, actor,
				map[string]any{"from": string(in.state), "to": string(state)}); err != nil {
				return err
			}
			if rep := reportOf(ctx); rep != nil {
				rep.StateChanges = append(rep.StateChanges, remediation.StateChange{TaskID: id, Title: in.title, From: in.state, To: state})
			}
		}
	}
	if len(regressions) > 0 {
		return r.recomputeInTx(ctx, tx, tenantID, regressions, actor)
	}
	return nil
}

// StaleTasksForPlatform lists, across tenants, live tasks with a member
// finding changed since the task was last recomputed (oldest first). Only the
// background reconcile calls it.
func (r *RemediationTaskRepository) StaleTasksForPlatform(ctx context.Context, limit int, skipTenants []shared.ID) ([]remediation.StaleTaskRef, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT t.tenant_id, t.id FROM remediation_tasks t
		WHERE t.state NOT IN ('canceled', 'archived')
		  AND NOT (t.tenant_id = ANY($2::uuid[]))
		  AND (t.top_priority IS NULL
		   OR EXISTS (SELECT 1 FROM remediation_task_members tm
		              JOIN findings f ON f.id = tm.finding_id AND f.tenant_id = tm.tenant_id
		              WHERE tm.tenant_id = t.tenant_id AND tm.task_id = t.id AND tm.left_at IS NULL
		                AND f.updated_at > t.recomputed_at)
		   -- A deleted finding takes its member row with it (cascade) and changes
		   -- no remaining finding, so a task whose stored member counts differ
		   -- from its live member rows is stale too.
		   OR (SELECT COUNT(*) FILTER (WHERE tm.role = 'primary') <> t.member_count
		              OR COUNT(*) FILTER (WHERE tm.role = 'related') <> t.related_count
		       FROM remediation_task_members tm
		       JOIN findings f ON f.id = tm.finding_id AND f.tenant_id = tm.tenant_id
		       WHERE tm.tenant_id = t.tenant_id AND tm.task_id = t.id AND tm.left_at IS NULL))
		ORDER BY t.recomputed_at
		LIMIT $1`, limit, pq.Array(tenantIDStrings(skipTenants)))
	if err != nil {
		return nil, fmt.Errorf("list stale tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []remediation.StaleTaskRef
	for rows.Next() {
		var ref remediation.StaleTaskRef
		if err := rows.Scan(&ref.TenantID, &ref.TaskID); err != nil {
			return nil, fmt.Errorf("list stale tasks: %w", err)
		}
		out = append(out, ref)
	}
	return out, rows.Err()
}

// TaskPlaces reads the place of every task in one statement. The conditions
// (organization, data scope, pentest member rule) apply before the first
// finding is chosen and before assets and files are counted.
//
// IS TRUE keeps the organization check of the joins from becoming an index
// condition of its own: with statistics older than a large import the planner
// expected one finding in the organization and read all of them again for
// every member row. Findings and assets are looked up by their id instead.
func (r *RemediationTaskRepository) TaskPlaces(ctx context.Context, tenantID shared.ID, taskIDs []shared.ID, scope *shared.DataScope, held bool) (map[shared.ID]remediation.TaskPlace, error) {
	out := make(map[shared.ID]remediation.TaskPlace, len(taskIDs))
	if len(taskIDs) == 0 {
		return out, nil
	}
	args := []any{tenantID.String(), pq.Array(rtIDStrings(taskIDs))}
	findingExpr := ""
	if held {
		// Holding a task also opens the place of its findings.
		findingExpr = "f.id"
	}
	cond, args := taskViewScopeCond("f.asset_id", findingExpr, scope, args)
	rows, err := r.db.QueryContext(ctx, `SELECT tm.task_id,
			(array_agg(COALESCE(a.name, '') ORDER BY f.sla_deadline ASC NULLS LAST, f.id))[1] AS asset_name,
			(array_agg(COALESCE(f.file_path, '') ORDER BY f.sla_deadline ASC NULLS LAST, f.id))[1] AS file_path,
			(array_agg(COALESCE(f.start_line, 0) ORDER BY f.sla_deadline ASC NULLS LAST, f.id))[1] AS line,
			COUNT(DISTINCT f.asset_id) AS assets,
			COUNT(DISTINCT NULLIF(f.file_path, '')) AS files,
			bool_and(COALESCE(f.metadata #>> '{`+vulnerability.FindingMetaSecretFacts+`,placeholder}', '') = 'true') AS sample
		FROM remediation_task_members tm
		JOIN findings f ON f.id = tm.finding_id AND (f.tenant_id = tm.tenant_id) IS TRUE
		LEFT JOIN assets a ON a.id = f.asset_id AND (a.tenant_id = f.tenant_id) IS TRUE
		WHERE tm.tenant_id = $1 AND tm.task_id = ANY($2::uuid[]) AND tm.left_at IS NULL AND tm.role = 'primary'
			AND NOT f.asset_out_of_scope AND `+cond+` AND `+pentestVisibilityCond(ctx, "f", "$1")+`
		GROUP BY tm.task_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("task places: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			id shared.ID
			p  remediation.TaskPlace
		)
		if err := rows.Scan(&id, &p.AssetName, &p.FilePath, &p.Line, &p.Assets, &p.Files, &p.SampleKey); err != nil {
			return nil, fmt.Errorf("scan task place: %w", err)
		}
		out[id] = p
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("task places: %w", err)
	}
	return out, nil
}

// ListMembers lists a task's active members (in the scope, when set).
func (r *RemediationTaskRepository) ListMembers(ctx context.Context, tenantID, taskID shared.ID, f remediation.MemberFilter, page pagination.Pagination) (pagination.Result[remediation.TaskMember], error) {
	args := []any{tenantID.String(), taskID.String()}
	conds := []string{"tm.tenant_id = $1", "tm.task_id = $2", "tm.left_at IS NULL"}
	if f.Role != "" {
		args = append(args, string(f.Role))
		conds = append(conds, fmt.Sprintf("tm.role = $%d", len(args)))
	}
	switch f.Status {
	case "":
	case "open":
		args = append(args, closedStatusArray())
		conds = append(conds, fmt.Sprintf("f.status <> ALL($%d::text[])", len(args)))
	case "closed":
		args = append(args, closedStatusArray())
		conds = append(conds, fmt.Sprintf("f.status = ANY($%d::text[])", len(args)))
	default:
		args = append(args, f.Status)
		conds = append(conds, fmt.Sprintf("f.status = $%d", len(args)))
	}
	cond, args := taskViewScopeCond("f.asset_id", "f.id", f.Scope, args)
	conds = append(conds, cond, pentestVisibilityCond(ctx, "f", "$1"))
	from := ` FROM remediation_task_members tm
		JOIN findings f ON f.id = tm.finding_id AND f.tenant_id = tm.tenant_id
		LEFT JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id
		WHERE ` + strings.Join(conds, " AND ")
	var total int64
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*)`+from, args...).Scan(&total); err != nil {
		return pagination.Result[remediation.TaskMember]{}, fmt.Errorf("count task members: %w", err)
	}
	q := `SELECT f.id, tm.role, tm.join_source, tm.joined_at, tm.joined_by,
		` + FindingDisplayTitleSQL + `, f.severity, f.status, COALESCE(f.priority_class, ''),
		f.asset_id, COALESCE(a.name, ''), COUNT(*) OVER (PARTITION BY f.asset_id), f.sla_deadline, ` + verifiedFixedSQL + from +
		` ORDER BY (tm.role = 'primary') DESC, f.sla_deadline ASC NULLS LAST, f.id` +
		fmt.Sprintf(` LIMIT %d OFFSET %d`, page.Limit(), page.Offset())
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return pagination.Result[remediation.TaskMember]{}, fmt.Errorf("list task members: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]remediation.TaskMember, 0)
	for rows.Next() {
		var (
			m                 remediation.TaskMember
			role, src         string
			joinedBy, assetID sql.NullString
			sla               sql.NullTime
		)
		if err := rows.Scan(&m.FindingID, &role, &src, &m.JoinedAt, &joinedBy, shown(&m.Title), &m.Severity, &m.Status,
			&m.PriorityClass, &assetID, &m.AssetName, &m.AssetFindings, &sla, &m.Verified); err != nil {
			return pagination.Result[remediation.TaskMember]{}, fmt.Errorf("scan task member: %w", err)
		}
		m.Role, m.JoinSource = remediation.MemberRole(role), remediation.JoinSource(src)
		m.JoinedBy, m.AssetID, m.SLADeadline = rtNullID(joinedBy), rtNullID(assetID), rtTimePtr(sla)
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return pagination.Result[remediation.TaskMember]{}, fmt.Errorf("list task members: %w", err)
	}
	return pagination.NewResult(out, total, page), nil
}

// ListEvents lists a task's timeline, newest first.
func (r *RemediationTaskRepository) ListEvents(ctx context.Context, tenantID, taskID shared.ID, page pagination.Pagination) (pagination.Result[remediation.TaskEvent], error) {
	var total int64
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM remediation_task_events WHERE tenant_id = $1 AND task_id = $2`,
		tenantID.String(), taskID.String()).Scan(&total); err != nil {
		return pagination.Result[remediation.TaskEvent]{}, fmt.Errorf("count task events: %w", err)
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id, task_id, kind, actor_id, actor_type, data, created_at
		FROM remediation_task_events WHERE tenant_id = $1 AND task_id = $2
		ORDER BY created_at DESC, id DESC`+fmt.Sprintf(` LIMIT %d OFFSET %d`, page.Limit(), page.Offset()),
		tenantID.String(), taskID.String())
	if err != nil {
		return pagination.Result[remediation.TaskEvent]{}, fmt.Errorf("list task events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]remediation.TaskEvent, 0)
	for rows.Next() {
		var (
			e     remediation.TaskEvent
			actor sql.NullString
			data  []byte
		)
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Kind, &actor, &e.ActorType, &data, &e.CreatedAt); err != nil {
			return pagination.Result[remediation.TaskEvent]{}, fmt.Errorf("scan task event: %w", err)
		}
		e.ActorID = rtNullID(actor)
		_ = json.Unmarshal(data, &e.Data)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return pagination.Result[remediation.TaskEvent]{}, fmt.Errorf("list task events: %w", err)
	}
	return pagination.NewResult(out, total, page), nil
}

// LiveTaskIDsByCampaign lists the campaign's tasks that still take work.
func (r *RemediationTaskRepository) LiveTaskIDsByCampaign(ctx context.Context, tenantID, campaignID shared.ID) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id FROM remediation_tasks
		WHERE tenant_id = $1 AND campaign_id = $2 AND state IN ('open', 'in_progress', 'verifying', 'on_hold')
		ORDER BY id`, tenantID.String(), campaignID.String())
	if err != nil {
		return nil, fmt.Errorf("list campaign tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("list campaign tasks: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// CampaignInTenant reports whether a remediation campaign belongs to the
// tenant.
func (r *RemediationTaskRepository) CampaignInTenant(ctx context.Context, tenantID, campaignID shared.ID) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM remediation_campaigns WHERE tenant_id = $1 AND id = $2)`,
		tenantID.String(), campaignID.String()).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("check campaign: %w", err)
	}
	return ok, nil
}

var _ remediation.TaskRepository = (*RemediationTaskRepository)(nil)

// isRegression reports a done or closed task with an open member again.
func isRegression(in taskDerivationInput, c remediation.TaskCounts) bool {
	if in.archived || in.manual != nil {
		return false
	}
	closed := in.state == remediation.TaskStateDone || in.state == remediation.TaskStateClosedUnverified
	return closed && c.Total > 0 && c.Closed < c.Total
}

// regressionTitle names the task of reopened findings: one "Regression: "
// prefix however often they came back.
func regressionTitle(source string) string {
	const prefix = "Regression: "
	for strings.HasPrefix(source, prefix) {
		source = strings.TrimPrefix(source, prefix)
	}
	return clipTitle(prefix + source)
}

// OwnerReaders maps each person who owns one of the tasks (its assignee, or a
// member of its team) to those of the tasks they own and can read: the rule
// the notices of a task are shown by.
func (r *RemediationTaskRepository) OwnerReaders(ctx context.Context, tenantID shared.ID, taskIDs []shared.ID) (map[shared.ID][]shared.ID, error) {
	out := map[shared.ID][]shared.ID{}
	if len(taskIDs) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT tm.user_id, t.id
		FROM remediation_tasks t
		JOIN tenant_members tm ON tm.tenant_id = t.tenant_id AND (
			tm.user_id = t.assignee_user_id
			OR EXISTS (SELECT 1 FROM group_members gm JOIN groups g ON g.id = gm.group_id
				WHERE g.id = t.assignee_group_id AND g.tenant_id = t.tenant_id AND g.is_active
				  AND gm.user_id = tm.user_id
				  AND (gm.expires_at IS NULL OR gm.expires_at > now())))
		JOIN users pu ON pu.id = tm.user_id AND pu.status = 'active'
		WHERE t.tenant_id = $1 AND t.id = ANY($2::uuid[])
		  AND tm.status = 'active' AND (tm.expires_at IS NULL OR tm.expires_at > now())
		  AND (EXISTS (SELECT 1 FROM v_user_effective_role ver
				WHERE ver.user_id = tm.user_id AND ver.tenant_id = $1 AND ver.role = 'owner')
			OR `+taskReadableSQL("$1", "tm.user_id", "t.id")+`)
		ORDER BY tm.user_id, t.created_at, t.id`, tenantID.String(), pq.Array(rtIDStrings(taskIDs)))
	if err != nil {
		return nil, fmt.Errorf("read task owners: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var user, task shared.ID
		if err := rows.Scan(&user, &task); err != nil {
			return nil, fmt.Errorf("scan task owner: %w", err)
		}
		out[user] = append(out[user], task)
	}
	return out, rows.Err()
}

// regressInTx opens a regression task linked to a closed task (same fix,
// owner, campaign and manual deadline) and moves the reopened findings into
// it. Returns the new task's id.
func (r *RemediationTaskRepository) regressInTx(ctx context.Context, tx *sql.Tx, tenantID, taskID shared.ID, actor *shared.ID) (shared.ID, error) {
	src, err := lockTaskInTx(ctx, tx, tenantID, taskID, 0)
	if err != nil {
		return shared.ID{}, err
	}
	reopened, err := queryIDsInTx(ctx, tx, `
		SELECT tm.finding_id FROM remediation_task_members tm
		JOIN findings f ON f.id = tm.finding_id AND f.tenant_id = tm.tenant_id
		WHERE tm.tenant_id = $1 AND tm.task_id = $2 AND tm.left_at IS NULL AND tm.role = 'primary'
		  AND f.status <> ALL($3::text[])
		ORDER BY tm.finding_id`, tenantID.String(), taskID.String(), closedStatusArray())
	if err != nil {
		return shared.ID{}, fmt.Errorf("read reopened findings: %w", err)
	}
	child := &remediation.Task{ID: shared.NewID(), TenantID: tenantID, Title: regressionTitle(src.Title)}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO remediation_tasks (id, tenant_id, action_id, campaign_id, title, description, assignee_user_id,
			assignee_group_id, manual_deadline, regression_of, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL)`,
		child.ID.String(), tenantID.String(), src.ActionID.String(), idArg(src.CampaignID), child.Title, src.Description,
		idArg(src.AssigneeUserID), idArg(src.AssigneeGroupID), timeArg(src.ManualDeadline), src.ID.String()); err != nil {
		return shared.ID{}, fmt.Errorf("create regression task: %w", err)
	}
	if err := leaveInTx(ctx, tx, src, reopened, remediation.LeftReasonRegressed, actor,
		map[string]any{"to_task_id": child.ID.String(), "to_task_title": child.Title}); err != nil {
		return shared.ID{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source, joined_by)
		SELECT $1, $2, f.id, 'primary', 'regression', NULL FROM findings f WHERE f.tenant_id = $1 AND f.id = ANY($3::uuid[])`,
		tenantID.String(), child.ID.String(), pq.Array(rtIDStrings(reopened))); err != nil {
		return shared.ID{}, fmt.Errorf("join regression task: %w", err)
	}
	if err := insertFindingTaskActivityInTx(ctx, tx, child, reopened, "joined", remediation.MemberRolePrimary, actor,
		map[string]any{"from_task_id": src.ID.String(), "from_task_title": src.Title, "reason": "regressed"}); err != nil {
		return shared.ID{}, err
	}
	if err := insertTaskEventInTx(ctx, tx, tenantID, child.ID, remediation.TaskEventCreated, actor,
		map[string]any{"title": child.Title, "members": len(reopened), "regression_of": src.ID.String(), "regression_of_title": src.Title}); err != nil {
		return shared.ID{}, err
	}
	if err := insertTaskEventInTx(ctx, tx, tenantID, src.ID, remediation.TaskEventRegressed, actor,
		map[string]any{"count": len(reopened), "regression_task_id": child.ID.String()}); err != nil {
		return shared.ID{}, err
	}
	if rep := reportOf(ctx); rep != nil {
		rep.Regressions = append(rep.Regressions, remediation.Regression{SourceID: src.ID, SourceTitle: src.Title,
			TaskID: child.ID, Title: child.Title, Findings: len(reopened)})
	}
	return child.ID, nil
}

// ActiveTaskIDsOfFindings lists the live tasks (primary or related member)
// holding any of the findings. The finding delete paths call it before the
// delete, because the member rows cascade away with the findings.
func (r *RemediationTaskRepository) ActiveTaskIDsOfFindings(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) ([]shared.ID, error) {
	if len(findingIDs) == 0 {
		return nil, nil
	}
	return r.taskIDs(ctx, `
		SELECT DISTINCT tm.task_id FROM remediation_task_members tm
		WHERE tm.tenant_id = $1 AND tm.finding_id = ANY($2::uuid[]) AND tm.left_at IS NULL`,
		tenantID.String(), pq.Array(rtIDStrings(findingIDs)))
}

// ActiveTaskIDsOfAsset lists the live tasks holding any finding of the asset.
func (r *RemediationTaskRepository) ActiveTaskIDsOfAsset(ctx context.Context, tenantID, assetID shared.ID) ([]shared.ID, error) {
	return r.taskIDs(ctx, `
		SELECT DISTINCT tm.task_id FROM remediation_task_members tm
		JOIN findings f ON f.id = tm.finding_id AND f.tenant_id = tm.tenant_id
		WHERE tm.tenant_id = $1 AND f.asset_id = $2 AND tm.left_at IS NULL`,
		tenantID.String(), assetID.String())
}

func (r *RemediationTaskRepository) taskIDs(ctx context.Context, q string, args ...any) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list tasks of findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("list tasks of findings: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// tenantIDStrings renders tenant ids for a `<> ALL`/`= ANY` uuid[] parameter
// (a nil list is an empty array, so the clause keeps every row).
func tenantIDStrings(ids []shared.ID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return out
}
