package postgres

// Campaign jobs (docs/architecture/campaigns.md, "Jobs"). Every statement is
// limited to the organization and the campaign of the ref.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/campaign"
	"github.com/openctemio/openctem/server/pkg/domain/campaignjob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/sqlday"
)

// The foreign keys that keep a campaign with jobs from being deleted.
const (
	jobPentestCampaignFK     = "fk_campaign_work_items_pentest"
	jobRemediationCampaignFK = "fk_campaign_work_items_remediation"
)

// holdsJobs reports a campaign delete refused because jobs point at it.
func holdsJobs(err error, constraint string) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23503" && pqErr.Constraint == constraint
}

// CampaignJobRepository implements campaignjob.Repository.
type CampaignJobRepository struct {
	db *DB
}

var _ campaignjob.Repository = (*CampaignJobRepository)(nil)

// NewCampaignJobRepository creates the repository.
func NewCampaignJobRepository(db *DB) *CampaignJobRepository {
	return &CampaignJobRepository{db: db}
}

func jobCampaignColumn(k campaign.Kind) string {
	if k == campaign.KindTest {
		return "pentest_campaign_id"
	}
	return "remediation_campaign_id"
}

// jobOfUser is "assigned to the user in $n, or to a group they are in".
func jobOfUser(n int) string {
	return fmt.Sprintf(`(w.assignee_user_id = $%[1]d OR w.assignee_group_id IN (
		SELECT gm.group_id FROM group_members gm
		JOIN groups mg ON mg.id = gm.group_id AND mg.tenant_id = w.tenant_id
		WHERE gm.user_id = $%[1]d))`, n)
}

var jobOverdue = `(w.state IN ('open', 'in_progress') AND w.due_date < ` + sqlday.Of("now()") + `)`

const jobSelect = `SELECT w.id, w.seq, w.title, w.description, w.assignee_user_id, w.assignee_group_id,
	COALESCE(u.name, g.name, ''), w.due_date, w.state, w.state_note, COALESCE(w.result, ''), w.conclusion,
	w.done_by, w.done_at, w.done_via, w.version, w.created_by, w.created_at, w.updated_at
	FROM campaign_work_items w
	LEFT JOIN users u ON u.id = w.assignee_user_id
	LEFT JOIN groups g ON g.id = w.assignee_group_id AND g.tenant_id = w.tenant_id`

func scanCampaignJob(row interface{ Scan(...any) error }, ref campaignjob.Ref) (*campaignjob.Job, error) {
	j := &campaignjob.Job{TenantID: ref.TenantID, Kind: ref.Kind, CampaignID: ref.CampaignID}
	var (
		id, state, result                  string
		assignee, group, doneBy, createdBy sql.NullString
		due, doneAt                        sql.NullTime
	)
	if err := row.Scan(&id, &j.Seq, &j.Title, &j.Description, &assignee, &group, &j.AssigneeName, &due,
		&state, &j.StateNote, &result, &j.Conclusion, &doneBy, &doneAt, &j.DoneVia, &j.Version,
		&createdBy, &j.CreatedAt, &j.UpdatedAt); err != nil {
		return nil, err
	}
	parsed, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("job id: %w", err)
	}
	j.ID, j.State, j.Result = parsed, campaignjob.State(state), campaignjob.Result(result)
	j.AssigneeUserID, j.AssigneeGroupID = parseNullID(assignee), parseNullID(group)
	j.DoneBy, j.CreatedBy = parseNullID(doneBy), parseNullID(createdBy)
	if due.Valid {
		t := due.Time.UTC()
		j.DueDate = &t
	}
	if doneAt.Valid {
		j.DoneAt = &doneAt.Time
	}
	return j, nil
}

func insertJobEvent(ctx context.Context, tx *sql.Tx, ref campaignjob.Ref, jobID shared.ID, ev campaignjob.Event) error {
	data := []byte("{}")
	if ev.Data != nil {
		b, err := json.Marshal(ev.Data)
		if err != nil {
			return fmt.Errorf("job history: %w", err)
		}
		data = b
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO campaign_work_item_events
		(tenant_id, work_item_id, kind, actor_id, actor_type, data) VALUES ($1, $2, $3, $4, $5, $6)`,
		ref.TenantID.String(), jobID.String(), ev.Kind, nullID(ev.ActorID), ev.ActorType, string(data)); err != nil {
		return fmt.Errorf("job history: %w", err)
	}
	return nil
}

// Create inserts the jobs and their history in one transaction. The campaign
// row is locked so that two creates cannot pass the limit together.
func (r *CampaignJobRepository) Create(ctx context.Context, ref campaignjob.Ref, jobs []*campaignjob.Job, ev campaignjob.Event) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("create jobs: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	lock := `SELECT id FROM remediation_campaigns WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE`
	if ref.Kind == campaign.KindTest {
		lock = `SELECT id FROM pentest_campaigns WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE`
	}
	var locked string
	err = tx.QueryRowContext(ctx, lock, ref.TenantID.String(), ref.CampaignID.String()).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return campaignjob.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("create jobs: %w", err)
	}
	var have int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM campaign_work_items WHERE tenant_id = $1 AND `+
		jobCampaignColumn(ref.Kind)+` = $2`, ref.TenantID.String(), ref.CampaignID.String()).Scan(&have); err != nil {
		return fmt.Errorf("count jobs: %w", err)
	}
	if have+len(jobs) > campaignjob.MaxPerOne {
		return fmt.Errorf("%w: a campaign holds at most %d jobs", shared.ErrValidation, campaignjob.MaxPerOne)
	}
	insert := `INSERT INTO campaign_work_items (id, tenant_id, ` + jobCampaignColumn(ref.Kind) + `, title, description,
		assignee_user_id, assignee_group_id, due_date, state, version, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING seq, created_at, updated_at`
	for _, j := range jobs {
		if err := tx.QueryRowContext(ctx, insert, j.ID.String(), ref.TenantID.String(), ref.CampaignID.String(),
			j.Title, j.Description, nullID(j.AssigneeUserID), nullID(j.AssigneeGroupID), nullTime(j.DueDate),
			string(j.State), j.Version, nullID(j.CreatedBy)).Scan(&j.Seq, &j.CreatedAt, &j.UpdatedAt); err != nil {
			return fmt.Errorf("create job: %w", err)
		}
		if err := insertJobEvent(ctx, tx, ref, j.ID, ev); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("create jobs: %w", err)
	}
	return nil
}

// Get returns one job of the campaign.
func (r *CampaignJobRepository) Get(ctx context.Context, ref campaignjob.Ref, id shared.ID) (*campaignjob.Job, error) {
	row := r.db.QueryRowContext(ctx, jobSelect+` WHERE w.tenant_id = $1 AND w.`+jobCampaignColumn(ref.Kind)+
		` = $2 AND w.id = $3`, ref.TenantID.String(), ref.CampaignID.String(), id.String())
	j, err := scanCampaignJob(row, ref)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, campaignjob.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get job: %w", err)
	}
	return j, nil
}

// List pages the campaign's jobs in the order they were added.
func (r *CampaignJobRepository) List(ctx context.Context, ref campaignjob.Ref, f campaignjob.ListFilter) ([]*campaignjob.Job, error) {
	where := []string{"w.tenant_id = $1", "w." + jobCampaignColumn(ref.Kind) + " = $2", "w.seq > $3"}
	args := []any{ref.TenantID.String(), ref.CampaignID.String(), f.AfterSeq}
	add := func(v any) int {
		args = append(args, v)
		return len(args)
	}
	if f.State != "" {
		where = append(where, fmt.Sprintf("w.state = $%d", add(string(f.State))))
	}
	if f.AssigneeID != nil {
		where = append(where, jobOfUser(add(f.AssigneeID.String())))
	}
	if f.OwnOf != nil {
		where = append(where, jobOfUser(add(f.OwnOf.String())))
	}
	if f.Overdue {
		where = append(where, jobOverdue)
	}
	limit := f.Limit
	if limit <= 0 || limit > campaignjob.PageSize+1 {
		limit = campaignjob.PageSize
	}
	q := jobSelect + " WHERE " + strings.Join(where, " AND ") + fmt.Sprintf(" ORDER BY w.seq LIMIT $%d", add(limit))
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []*campaignjob.Job{}
	for rows.Next() {
		j, err := scanCampaignJob(rows, ref)
		if err != nil {
			return nil, fmt.Errorf("list jobs: %w", err)
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// Summary counts the campaign's jobs by state.
func (r *CampaignJobRepository) Summary(ctx context.Context, ref campaignjob.Ref, ownOf *shared.ID) (campaignjob.Summary, error) {
	var s campaignjob.Summary
	args := []any{ref.TenantID.String(), ref.CampaignID.String()}
	q := `SELECT count(*), count(*) FILTER (WHERE w.state = 'open'), count(*) FILTER (WHERE w.state = 'in_progress'),
		count(*) FILTER (WHERE w.state = 'done'), count(*) FILTER (WHERE w.state = 'canceled'),
		count(*) FILTER (WHERE ` + jobOverdue + `)
		FROM campaign_work_items w WHERE w.tenant_id = $1 AND w.` + jobCampaignColumn(ref.Kind) + ` = $2`
	if ownOf != nil {
		args = append(args, ownOf.String())
		q += " AND " + jobOfUser(len(args))
	}
	err := r.db.QueryRowContext(ctx, q, args...).Scan(&s.Total, &s.Open, &s.InProgress, &s.Done, &s.Canceled, &s.Overdue)
	if err != nil {
		return s, fmt.Errorf("count jobs: %w", err)
	}
	return s, nil
}

// Update writes the job if nobody changed it since it was read.
func (r *CampaignJobRepository) Update(ctx context.Context, ref campaignjob.Ref, j *campaignjob.Job, ev campaignjob.Event) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("update job: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var result sql.NullString
	if j.Result != "" {
		result = sql.NullString{String: string(j.Result), Valid: true}
	}
	err = tx.QueryRowContext(ctx, `UPDATE campaign_work_items SET title = $1, description = $2,
		assignee_user_id = $3, assignee_group_id = $4, due_date = $5, state = $6, state_note = $7,
		result = $8, conclusion = $9, done_by = $10, done_at = $11, done_via = $12,
		version = version + 1, updated_at = now()
		WHERE tenant_id = $13 AND `+jobCampaignColumn(ref.Kind)+` = $14 AND id = $15 AND version = $16
		RETURNING version, updated_at`,
		j.Title, j.Description, nullID(j.AssigneeUserID), nullID(j.AssigneeGroupID), nullTime(j.DueDate),
		string(j.State), j.StateNote, result, j.Conclusion, nullID(j.DoneBy), nullTime(j.DoneAt), j.DoneVia,
		ref.TenantID.String(), ref.CampaignID.String(), j.ID.String(), j.Version).Scan(&j.Version, &j.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return campaignjob.ErrVersion
	}
	if err != nil {
		return fmt.Errorf("update job: %w", err)
	}
	if err := insertJobEvent(ctx, tx, ref, j.ID, ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("update job: %w", err)
	}
	return nil
}

// IsGroupMember reports whether the user is in the organization's group.
func (r *CampaignJobRepository) IsGroupMember(ctx context.Context, tenantID, groupID, userID shared.ID) (bool, error) {
	return r.exists(ctx, `SELECT EXISTS (SELECT 1 FROM group_members gm
		JOIN groups g ON g.id = gm.group_id AND g.tenant_id = $1
		WHERE gm.group_id = $2 AND gm.user_id = $3)`, tenantID.String(), groupID.String(), userID.String())
}

// Findings returns, of each job, the linked findings the viewer may see and
// how many they may not.
func (r *CampaignJobRepository) Findings(ctx context.Context, ref campaignjob.Ref, jobIDs []shared.ID,
	scope *shared.DataScope,
) (map[shared.ID][]shared.ID, map[shared.ID]int, error) {
	seen, hidden := map[shared.ID][]shared.ID{}, map[shared.ID]int{}
	if len(jobIDs) == 0 {
		return seen, hidden, nil
	}
	ids := make([]string, len(jobIDs))
	for i, id := range jobIDs {
		ids[i] = id.String()
	}
	args := []any{ref.TenantID.String(), ref.CampaignID.String(), pq.Array(ids)}
	visible, args := findingVisibleCond(ctx, "f", "$1", scope, args)
	rows, err := r.db.QueryContext(ctx, `SELECT l.work_item_id, l.finding_id, COALESCE(`+visible+`, false)
		FROM campaign_work_item_findings l
		JOIN campaign_work_items w ON w.id = l.work_item_id AND w.tenant_id = $1
		JOIN findings f ON f.id = l.finding_id AND f.tenant_id = $1
		WHERE l.tenant_id = $1 AND w.`+jobCampaignColumn(ref.Kind)+` = $2 AND l.work_item_id = ANY($3)
		ORDER BY l.linked_at, l.finding_id`, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("job findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var job, finding string
		var ok bool
		if err := rows.Scan(&job, &finding, &ok); err != nil {
			return nil, nil, fmt.Errorf("job findings: %w", err)
		}
		jid, err := shared.IDFromString(job)
		if err != nil {
			return nil, nil, fmt.Errorf("job findings: %w", err)
		}
		fid, err := shared.IDFromString(finding)
		if err != nil {
			return nil, nil, fmt.Errorf("job findings: %w", err)
		}
		if ok {
			seen[jid] = append(seen[jid], fid)
		} else {
			hidden[jid]++
		}
	}
	return seen, hidden, rows.Err()
}

// linkableJobFindings refuses findings the viewer may not see and, for a Test
// campaign, the findings of another Test campaign. Both are "not found".
func linkableJobFindings(ctx context.Context, tx *sql.Tx, ref campaignjob.Ref, ids []string, scope *shared.DataScope) error {
	args := []any{ref.TenantID.String(), pq.Array(ids)}
	visible, args := findingVisibleCond(ctx, "f", "$1", scope, args)
	q := `SELECT count(*) FROM findings f WHERE f.tenant_id = $1 AND f.id = ANY($2) AND ` + visible
	if ref.Kind == campaign.KindTest {
		args = append(args, ref.CampaignID.String())
		q += fmt.Sprintf(" AND (f.pentest_campaign_id IS NULL OR f.pentest_campaign_id = $%d)", len(args))
	}
	var n int
	if err := tx.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
		return fmt.Errorf("link findings: %w", err)
	}
	if n != len(ids) {
		return campaignjob.ErrFindingNotFound
	}
	return nil
}

// lockJob locks the job's row, so that links to it are counted one at a time.
func lockJob(ctx context.Context, tx *sql.Tx, ref campaignjob.Ref, jobID shared.ID) error {
	var locked string
	err := tx.QueryRowContext(ctx, `SELECT id FROM campaign_work_items WHERE tenant_id = $1 AND `+
		jobCampaignColumn(ref.Kind)+` = $2 AND id = $3 FOR NO KEY UPDATE`,
		ref.TenantID.String(), ref.CampaignID.String(), jobID.String()).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return campaignjob.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("lock job: %w", err)
	}
	return nil
}

// Link links findings to the job, all or none.
func (r *CampaignJobRepository) Link(ctx context.Context, ref campaignjob.Ref, jobID shared.ID, findingIDs []shared.ID,
	scope *shared.DataScope, ev campaignjob.Event,
) error {
	ids := make([]string, len(findingIDs))
	for i, id := range findingIDs {
		ids[i] = id.String()
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("link findings: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockJob(ctx, tx, ref, jobID); err != nil {
		return err
	}
	if err := linkableJobFindings(ctx, tx, ref, ids, scope); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO campaign_work_item_findings (tenant_id, work_item_id, finding_id, linked_by)
		SELECT $1, $2, f.id, $3 FROM findings f WHERE f.tenant_id = $1 AND f.id = ANY($4)
		ON CONFLICT (work_item_id, finding_id) DO NOTHING`,
		ref.TenantID.String(), jobID.String(), nullID(ev.ActorID), pq.Array(ids))
	if err != nil {
		return fmt.Errorf("link findings: %w", err)
	}
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM campaign_work_item_findings
		WHERE tenant_id = $1 AND work_item_id = $2`, ref.TenantID.String(), jobID.String()).Scan(&total); err != nil {
		return fmt.Errorf("link findings: %w", err)
	}
	if total > campaignjob.MaxFindings {
		return fmt.Errorf("%w: a job holds at most %d findings", shared.ErrValidation, campaignjob.MaxFindings)
	}
	if added, _ := res.RowsAffected(); added > 0 {
		if err := insertJobEvent(ctx, tx, ref, jobID, ev); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("link findings: %w", err)
	}
	return nil
}

// Unlink removes one link the viewer may see.
func (r *CampaignJobRepository) Unlink(ctx context.Context, ref campaignjob.Ref, jobID, findingID shared.ID,
	scope *shared.DataScope, ev campaignjob.Event,
) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("unlink finding: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockJob(ctx, tx, ref, jobID); err != nil {
		return err
	}
	args := []any{ref.TenantID.String(), jobID.String(), findingID.String()}
	visible, args := findingVisibleCond(ctx, "f", "$1", scope, args)
	res, err := tx.ExecContext(ctx, `DELETE FROM campaign_work_item_findings l USING findings f
		WHERE l.tenant_id = $1 AND l.work_item_id = $2 AND l.finding_id = $3
		  AND f.id = l.finding_id AND f.tenant_id = $1 AND `+visible, args...)
	if err != nil {
		return fmt.Errorf("unlink finding: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return campaignjob.ErrFindingNotFound
	}
	if err := insertJobEvent(ctx, tx, ref, jobID, ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("unlink finding: %w", err)
	}
	return nil
}

// UserHoldsPermission reports whether the user is a person who may act now in
// the organization and holds the permission.
func (r *CampaignJobRepository) UserHoldsPermission(ctx context.Context, tenantID, userID shared.ID, permission string) (bool, error) {
	return r.exists(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_members m
		JOIN users u ON u.id = m.user_id
		LEFT JOIN v_user_effective_role ver ON ver.tenant_id = m.tenant_id AND ver.user_id = m.user_id
		WHERE m.tenant_id = $1 AND m.user_id = $2 AND u.kind = 'person' AND `+effectiveHolderSQL("$3")+`)`,
		tenantID.String(), userID.String(), permission)
}

// GroupHasCampaignRole reports whether the group is on the Test campaign's
// team with one of the roles.
func (r *CampaignJobRepository) GroupHasCampaignRole(ctx context.Context, ref campaignjob.Ref, groupID shared.ID, roles []string) (bool, error) {
	return r.exists(ctx, `SELECT EXISTS (SELECT 1 FROM pentest_campaign_group_grants
		WHERE tenant_id = $1 AND campaign_id = $2 AND group_id = $3 AND role = ANY($4))`,
		ref.TenantID.String(), ref.CampaignID.String(), groupID.String(), pq.Array(roles))
}

// GroupInTenant reports whether the group is the organization's.
func (r *CampaignJobRepository) GroupInTenant(ctx context.Context, tenantID, groupID shared.ID) (bool, error) {
	return r.exists(ctx, `SELECT EXISTS (SELECT 1 FROM groups WHERE tenant_id = $1 AND id = $2)`,
		tenantID.String(), groupID.String())
}

func (r *CampaignJobRepository) exists(ctx context.Context, q string, args ...any) (bool, error) {
	var ok bool
	if err := r.db.QueryRowContext(ctx, q, args...).Scan(&ok); err != nil {
		return false, fmt.Errorf("campaign jobs: %w", err)
	}
	return ok, nil
}
