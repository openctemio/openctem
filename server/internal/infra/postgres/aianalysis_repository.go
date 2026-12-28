package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/serviceaccount"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AIAnalysisRepository stores AI agents, their owners and their runs
// (docs/architecture/ai-analysis.md). Every query filters on tenant_id,
// except the sweep and the reaper, which are system jobs.
type AIAnalysisRepository struct {
	db *DB
}

// NewAIAnalysisRepository creates the repository.
func NewAIAnalysisRepository(db *DB) *AIAnalysisRepository {
	return &AIAnalysisRepository{db: db}
}

var (
	_ aianalysis.AIAgentRepository = (*AIAnalysisRepository)(nil)
	_ aianalysis.RunRepository     = (*AIAnalysisRepository)(nil)
)

// ---- AI agents ----

// Create stores the service account, the AI profile and the owners in one
// transaction.
func (r *AIAnalysisRepository) Create(ctx context.Context, in aianalysis.NewAIAgent) error {
	a := in.AIAgent
	if len(in.Owners) == 0 {
		return aianalysis.ErrOwnerRequired
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := createServiceAccountTx(ctx, tx, &serviceaccount.ServiceAccount{
		ID: a.ID, TenantID: a.TenantID, Name: a.Name, Description: a.Description, OwnerID: a.CreatedBy,
	}); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ai_agents (user_id, tenant_id, role, preset, status, data_class_ceiling, executor,
			runs_per_hour, actions_per_hour, tokens_month, attested_at, attested_by, attest_due_at, created_by)
		VALUES ($1, $2, $3, $4, 'active', $5, $6, $7, $8, $9, $10, $11, $12, $11)`,
		a.ID, a.TenantID, a.Role, a.Preset, a.DataClassCeiling, a.Executor, a.RunsPerHour, a.ActionsPerHour,
		a.TokensMonth, a.AttestedAt, nullID(a.CreatedBy), a.AttestDueAt); err != nil {
		return fmt.Errorf("create ai agent: %w", err)
	}
	if err := insertAIAgentOwners(ctx, tx, a.TenantID, a.ID, in.Owners, a.CreatedBy); err != nil {
		return err
	}
	return tx.Commit()
}

func insertAIAgentOwners(ctx context.Context, tx *sql.Tx, tenantID, aiAgentID shared.ID, owners []aianalysis.OwnerRef, by *shared.ID) error {
	for _, o := range owners {
		var userID, groupID sql.NullString
		switch o.Kind {
		case aianalysis.OwnerUser:
			userID = sql.NullString{String: o.ID.String(), Valid: true}
		case aianalysis.OwnerTeam:
			groupID = sql.NullString{String: o.ID.String(), Valid: true}
		default:
			return fmt.Errorf("%w: unknown owner kind", shared.ErrValidation)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO ai_agent_owners (tenant_id, ai_agent_id, user_id, group_id, added_by)
			VALUES ($1, $2, $3, $4, $5)`, tenantID, aiAgentID, userID, groupID, nullID(by)); err != nil {
			if isCheckViolation(err) || isUniqueViolation(err) {
				return fmt.Errorf("%w: an owner is not a person or team of this organization, or is listed twice", shared.ErrValidation)
			}
			return fmt.Errorf("add ai agent owner: %w", err)
		}
	}
	return nil
}

const aiAgentSelect = `
	SELECT a.user_id, a.tenant_id, u.name, COALESCE(u.preferences->>'description', ''), a.role, a.preset, a.status,
	       COALESCE(a.pause_reason, ''), a.data_class_ceiling, a.executor, a.runs_per_hour, a.actions_per_hour,
	       a.tokens_month, a.attested_at, a.attested_by, a.attest_due_at, a.created_by, a.created_at, a.updated_at,
	       COALESCE((SELECT json_agg(json_build_object(
	                    'kind', CASE WHEN o.user_id IS NOT NULL THEN 'user' ELSE 'team' END,
	                    'id', COALESCE(o.user_id, o.group_id),
	                    'name', COALESCE(ou.name, ou.email, og.name, ''))
	                  ORDER BY o.added_at, o.id)
	                 FROM ai_agent_owners o
	                 LEFT JOIN users ou ON ou.id = o.user_id
	                 LEFT JOIN groups og ON og.id = o.group_id AND og.tenant_id = o.tenant_id
	                 WHERE o.ai_agent_id = a.user_id AND o.tenant_id = a.tenant_id), '[]')
	FROM ai_agents a
	JOIN users u ON u.id = a.user_id`

func scanAIAgent(row rowScanner) (*aianalysis.AIAgent, error) {
	var (
		a          aianalysis.AIAgent
		reason     string
		attestedBy sql.NullString
		createdBy  sql.NullString
		owners     []byte
	)
	if err := row.Scan(&a.ID, &a.TenantID, &a.Name, &a.Description, &a.Role, &a.Preset, &a.Status, &reason,
		&a.DataClassCeiling, &a.Executor, &a.RunsPerHour, &a.ActionsPerHour, &a.TokensMonth, &a.AttestedAt,
		&attestedBy, &a.AttestDueAt, &createdBy, &a.CreatedAt, &a.UpdatedAt, &owners); err != nil {
		return nil, err
	}
	a.PauseReason = aianalysis.PauseReason(reason)
	a.AttestedBy = nullIDFromString(attestedBy)
	a.CreatedBy = nullIDFromString(createdBy)
	if err := json.Unmarshal(owners, &a.Owners); err != nil {
		return nil, fmt.Errorf("decode ai agent owners: %w", err)
	}
	return &a, nil
}

// Get reads one AI agent of the tenant.
func (r *AIAnalysisRepository) Get(ctx context.Context, tenantID, id shared.ID) (*aianalysis.AIAgent, error) {
	a, err := scanAIAgent(r.db.QueryRowContext(ctx, aiAgentSelect+` WHERE a.tenant_id = $1 AND a.user_id = $2`, tenantID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, aianalysis.ErrAIAgentNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get ai agent: %w", err)
	}
	return a, nil
}

// List returns the tenant's AI agents by name.
func (r *AIAnalysisRepository) List(ctx context.Context, tenantID shared.ID) ([]*aianalysis.AIAgent, error) {
	return r.listAIAgents(ctx, aiAgentSelect+` WHERE a.tenant_id = $1 ORDER BY u.name, a.user_id LIMIT 200`, tenantID)
}

// ListActive returns active AI agents of every organization (the sweep).
func (r *AIAnalysisRepository) ListActive(ctx context.Context, limit int) ([]*aianalysis.AIAgent, error) {
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	return r.listAIAgents(ctx, aiAgentSelect+` WHERE a.status = 'active' ORDER BY a.user_id LIMIT $1`, limit)
}

func (r *AIAnalysisRepository) listAIAgents(ctx context.Context, q string, args ...any) ([]*aianalysis.AIAgent, error) {
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list ai agents: %w", err)
	}
	defer rows.Close()
	var out []*aianalysis.AIAgent
	for rows.Next() {
		a, err := scanAIAgent(rows)
		if err != nil {
			return nil, fmt.Errorf("scan ai agent: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetOwners replaces the owners in one transaction.
func (r *AIAnalysisRepository) SetOwners(ctx context.Context, tenantID, id shared.ID, owners []aianalysis.OwnerRef, by shared.ID) error {
	if len(owners) == 0 {
		return aianalysis.ErrOwnerRequired
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM ai_agents WHERE tenant_id = $1 AND user_id = $2 FOR UPDATE)`,
		tenantID, id).Scan(&exists); err != nil {
		return fmt.Errorf("lock ai agent: %w", err)
	}
	if !exists {
		return aianalysis.ErrAIAgentNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM ai_agent_owners WHERE tenant_id = $1 AND ai_agent_id = $2`, tenantID, id); err != nil {
		return fmt.Errorf("clear ai agent owners: %w", err)
	}
	if err := insertAIAgentOwners(ctx, tx, tenantID, id, owners, &by); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ai_agents SET updated_at = now() WHERE tenant_id = $1 AND user_id = $2`, tenantID, id); err != nil {
		return fmt.Errorf("touch ai agent: %w", err)
	}
	return tx.Commit()
}

// SetStatus moves an AI agent between statuses, guarded by from.
func (r *AIAnalysisRepository) SetStatus(ctx context.Context, tenantID, id shared.ID, from []aianalysis.Status, to aianalysis.Status, reason aianalysis.PauseReason) (bool, error) {
	allowed := make([]string, 0, len(from))
	for _, s := range from {
		allowed = append(allowed, string(s))
	}
	var pause sql.NullString
	if to != aianalysis.StatusActive {
		pause = sql.NullString{String: string(reason), Valid: true}
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE ai_agents SET status = $3, pause_reason = $4, updated_at = now()
		WHERE tenant_id = $1 AND user_id = $2 AND (cardinality($5::text[]) = 0 OR status = ANY($5::text[]))`,
		tenantID, id, to, pause, pq.Array(allowed))
	if err != nil {
		return false, fmt.Errorf("set ai agent status: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("set ai agent status: %w", err)
	}
	if n == 0 {
		if _, gerr := r.Get(ctx, tenantID, id); gerr != nil {
			return false, gerr
		}
		return false, nil
	}
	return true, nil
}

// SetPreset records the preset the AI agent's role came from.
func (r *AIAnalysisRepository) SetPreset(ctx context.Context, tenantID, id shared.ID, p aianalysis.Preset) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE ai_agents SET preset = $3, updated_at = now() WHERE tenant_id = $1 AND user_id = $2`, tenantID, id, p)
	if err != nil {
		return fmt.Errorf("set ai agent preset: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return aianalysis.ErrAIAgentNotFound
	}
	return nil
}

// SetExecutor sets where the AI agent's runs execute.
func (r *AIAnalysisRepository) SetExecutor(ctx context.Context, tenantID, id shared.ID, e aianalysis.Executor) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE ai_agents SET executor = $3, updated_at = now() WHERE tenant_id = $1 AND user_id = $2`, tenantID, id, e)
	if err != nil {
		return fmt.Errorf("set ai agent executor: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return aianalysis.ErrAIAgentNotFound
	}
	return nil
}

// Attest records an owner's attestation.
func (r *AIAnalysisRepository) Attest(ctx context.Context, tenantID, id, by shared.ID, at, due time.Time) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE ai_agents SET attested_at = $3, attested_by = $4, attest_due_at = $5, updated_at = now()
		WHERE tenant_id = $1 AND user_id = $2`, tenantID, id, at, by, due)
	if err != nil {
		return fmt.Errorf("attest ai agent: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return aianalysis.ErrAIAgentNotFound
	}
	return nil
}

// PeopleOf lists the people who answer for an owner list now.
func (r *AIAnalysisRepository) PeopleOf(ctx context.Context, tenantID shared.ID, owners []aianalysis.OwnerRef, now time.Time) ([]shared.ID, error) {
	var users, groups []string
	for _, o := range owners {
		switch o.Kind {
		case aianalysis.OwnerUser:
			users = append(users, o.ID.String())
		case aianalysis.OwnerTeam:
			groups = append(groups, o.ID.String())
		}
	}
	if len(users)+len(groups) == 0 {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT p.user_id FROM (
		    SELECT unnest($2::uuid[]) AS user_id
		    UNION
		    SELECT gm.user_id FROM groups g
		    JOIN group_members gm ON gm.group_id = g.id AND (gm.expires_at IS NULL OR gm.expires_at > $4)
		    WHERE g.tenant_id = $1 AND g.is_active AND g.id = ANY($3::uuid[])
		) p
		JOIN users u ON u.id = p.user_id AND u.kind = 'person' AND u.status = 'active'
		JOIN tenant_members m ON m.user_id = p.user_id AND m.tenant_id = $1 AND m.status = 'active'
		     AND (m.expires_at IS NULL OR m.expires_at > $4)
		ORDER BY p.user_id
		LIMIT 500`, tenantID, pq.Array(users), pq.Array(groups), now)
	if err != nil {
		return nil, fmt.Errorf("list accountable people: %w", err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var uid shared.ID
		if err := rows.Scan(&uid); err != nil {
			return nil, fmt.Errorf("scan accountable person: %w", err)
		}
		out = append(out, uid)
	}
	return out, rows.Err()
}

// Delete removes the AI agent's service account (the profile, owners, roles,
// team memberships and keys go with it). Its runs keep their rows; one still
// running ends as refused, and nothing it answers later is applied.
func (r *AIAnalysisRepository) Delete(ctx context.Context, tenantID, id shared.ID) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// The lock keeps new runs out until the AI agent is gone.
	var locked string
	err = tx.QueryRowContext(ctx, `SELECT user_id::text FROM ai_agents WHERE tenant_id = $1 AND user_id = $2 FOR UPDATE`,
		tenantID, id).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return aianalysis.ErrAIAgentNotFound
	}
	if err != nil {
		return fmt.Errorf("lock ai agent: %w", err)
	}
	// Only a run that ended may lose its AI agent (chk_ai_runs_ai_agent).
	if _, err := tx.ExecContext(ctx, `
		UPDATE ai_runs SET status = 'refused', error_code = $3, completed_at = now(), updated_at = now()
		WHERE tenant_id = $1 AND ai_agent_id = $2 AND status IN ('queued', 'running', 'waiting_tool', 'waiting_approval')`,
		tenantID, id, aianalysis.ErrorAIAgentUnavailable); err != nil {
		return fmt.Errorf("end the ai agent's runs: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
		DELETE FROM users u USING ai_agents a
		WHERE a.user_id = u.id AND a.tenant_id = $1 AND u.id = $2 AND u.kind = 'service' AND u.service_tenant_id = $1`,
		tenantID, id)
	if err != nil {
		return fmt.Errorf("delete ai agent: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return aianalysis.ErrAIAgentNotFound
	}
	return tx.Commit()
}

// IsAgent reports whether the user is one of the tenant's AI agents.
func (r *AIAnalysisRepository) IsAIAgent(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	var ok bool
	if err := r.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM ai_agents WHERE tenant_id = $1 AND user_id = $2)`, tenantID, userID).Scan(&ok); err != nil {
		return false, fmt.Errorf("check ai agent: %w", err)
	}
	return ok, nil
}

// ---- runs ----

const aiRunColumns = `id, tenant_id, ai_agent_id, use_case, kind, subject_type, subject_id, executor, status, data_class,
	fields_sent, fields_withheld, COALESCE(bundle_digest, ''), COALESCE(prompt_template_id, ''),
	COALESCE(prompt_template_digest, ''), COALESCE(output_schema, ''), COALESCE(provider, ''), COALESCE(model, ''),
	steps, tool_calls, actions, tokens_in, tokens_out, cost_micro_usd, duration_ms, COALESCE(error_code, ''),
	triggered_by, trigger, accountable, legacy_output, deadline_at, started_at, completed_at, created_at,
	sensor_id, command_id, COALESCE(result_digest, ''), injection_suspected,
	subject_row_version, COALESCE(model_family, ''), COALESCE(outcome, ''), action_log`

// CreateRun inserts a run. A second live run for the same use case and
// subject is ErrRunInFlight, or ErrAIAgentOnIt when the first is work of an AI
// agent somebody connected. That work makes room once its agent went silent.
func (r *AIAnalysisRepository) CreateRun(ctx context.Context, run *aianalysis.Run) error {
	if run.ID.IsZero() {
		run.ID = shared.NewID()
	}
	err := insertAIRun(ctx, r.db, run)
	if !errors.Is(err, aianalysis.ErrRunInFlight) || run.SubjectType != aianalysis.SubjectFinding {
		return err
	}
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		// Whoever starts work on a finding, or ends silent work for it, does so
		// under this lock.
		if err := lockAIQueueOf(ctx, tx, run.TenantID); err != nil {
			return fmt.Errorf("start ai run: %w", err)
		}
		finding := run.SubjectID.String()
		taken, err := makeRoomForAIRun(ctx, tx, run.TenantID, string(run.UseCase), []string{finding}, run.ID.String())
		if err != nil {
			return fmt.Errorf("start ai run: %w", err)
		}
		if taken[finding] {
			return aianalysis.ErrAIAgentOnIt
		}
		// Refused again: the silent work was not in the way, and stays.
		return insertAIRun(ctx, tx, run)
	})
}

func insertAIRun(ctx context.Context, db rowQuerier, run *aianalysis.Run) error {
	acc, err := json.Marshal(nonNilOwners(run.Accountable))
	if err != nil {
		return fmt.Errorf("encode accountable: %w", err)
	}
	// A live run of this subject and use case past its deadline (its
	// executor died) gives up the slot first, in the same statement.
	err = db.QueryRowContext(ctx, `
		WITH expired AS (
		    UPDATE ai_runs SET status = 'failed', error_code = '`+aianalysis.ErrorTimeout+`', completed_at = now(), updated_at = now()
		    WHERE tenant_id = $2 AND use_case = $4 AND subject_id = $7 AND NOT shadow
		      AND status IN ('queued', 'running', 'waiting_tool', 'waiting_approval') AND deadline_at < now()
		    RETURNING id
		)
		INSERT INTO ai_runs (id, tenant_id, ai_agent_id, use_case, kind, subject_type, subject_id, executor, status,
			data_class, triggered_by, trigger, accountable, deadline_at, started_at)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15
		FROM (SELECT count(*) FROM expired) e
		RETURNING created_at`,
		run.ID, run.TenantID, nullID(run.AIAgentID), run.UseCase, run.Kind, run.SubjectType, run.SubjectID,
		run.Executor, run.Status, run.DataClass, nullID(run.TriggeredBy), run.Trigger, acc,
		nullTime(run.DeadlineAt), nullTime(run.StartedAt),
	).Scan(&run.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return aianalysis.ErrRunInFlight
		}
		return fmt.Errorf("insert ai run: %w", err)
	}
	return nil
}

func nonNilOwners(o []aianalysis.OwnerRef) []aianalysis.OwnerRef {
	if o == nil {
		return []aianalysis.OwnerRef{}
	}
	return o
}

// UpdateRun stores the outcome and provenance of a run.
func (r *AIAnalysisRepository) UpdateRun(ctx context.Context, run *aianalysis.Run) error {
	n, err := r.updateRun(ctx, run, "")
	if err != nil {
		return err
	}
	if n == 0 {
		return aianalysis.ErrRunNotFound
	}
	return nil
}

// FinishClaimedRun stores the outcome of a worker run that took a result,
// only while the run is still the claim this caller made (running, with
// this result digest): a run the deadline sweep ended meanwhile is left as
// the sweep wrote it. False when it was not written.
func (r *AIAnalysisRepository) FinishClaimedRun(ctx context.Context, run *aianalysis.Run) (bool, error) {
	n, err := r.updateRun(ctx, run, ` AND status = 'running' AND result_digest = $24`)
	return n == 1, err
}

// updateRun writes the run's fields where guard also holds; it returns the
// rows written.
func (r *AIAnalysisRepository) updateRun(ctx context.Context, run *aianalysis.Run, guard string) (int64, error) {
	var actionLog any
	if len(run.ActionLog) > 0 {
		entries := run.ActionLog
		if len(entries) > aianalysis.MaxActionLog {
			entries = entries[:aianalysis.MaxActionLog]
		}
		b, err := json.Marshal(entries)
		if err != nil {
			return 0, fmt.Errorf("encode ai run action log: %w", err)
		}
		actionLog = b
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE ai_runs SET status = $3, data_class = $4, fields_sent = $5, fields_withheld = $6,
			bundle_digest = $7, prompt_template_id = $8, prompt_template_digest = $9, output_schema = $10,
			provider = $11, model = $12, steps = $13, tool_calls = $14, actions = $15, tokens_in = $16,
			tokens_out = $17, cost_micro_usd = $18, duration_ms = $19, error_code = $20,
			started_at = $21, completed_at = $22, sensor_id = $23, result_digest = $24,
			injection_suspected = $25, subject_row_version = $26, model_family = $27, outcome = $28,
			action_log = $29, updated_at = now()
		WHERE tenant_id = $1 AND id = $2`+guard,
		run.TenantID, run.ID, run.Status, run.DataClass, pq.Array(nonNil(run.FieldsSent)),
		pq.Array(nonNil(run.FieldsWithheld)), nullStr(run.BundleDigest), nullStr(run.PromptTemplateID),
		nullStr(run.PromptTemplateDigest), nullStr(run.OutputSchema), nullStr(run.Provider), nullStr(run.Model),
		run.Steps, run.ToolCalls, run.Actions, run.TokensIn, run.TokensOut, run.CostMicroUSD,
		nullIntPtr(run.DurationMS), nullStr(run.ErrorCode),
		nullTime(run.StartedAt), nullTime(run.CompletedAt), nullID(run.SensorID), nullStr(run.ResultDigest),
		run.InjectionSuspected, nullInt64Ptr(run.SubjectRowVersion), nullStr(run.ModelFamily), nullStr(string(run.Outcome)),
		actionLog)
	if err != nil {
		return 0, fmt.Errorf("update ai run: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// BindRunCommand records the analysis job of a queued worker run.
func (r *AIAnalysisRepository) BindRunCommand(ctx context.Context, tenantID, runID, commandID shared.ID) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE ai_runs SET command_id = $3, updated_at = now()
		WHERE tenant_id = $1 AND id = $2 AND status = 'queued' AND command_id IS NULL
		  AND executor IN ('platform_worker', 'tenant_worker')`, tenantID, runID, commandID)
	if err != nil {
		return false, fmt.Errorf("bind ai run command: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SettleWorkerRuns ends live worker runs that can no longer get a result:
// past their deadline, or whose analysis job (same tenant) failed, expired,
// was canceled or is gone. A run in this server past its deadline, which its
// process left behind, ends too. A system job across organizations; each run is
// matched on its own tenant and id, and a run a worker completed in the
// meantime is left alone (the status is checked again in the update).
func (r *AIAnalysisRepository) SettleWorkerRuns(ctx context.Context, limit int) ([]aianalysis.SettledRun, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := r.db.QueryContext(ctx, `
		WITH due AS (
		    SELECT r.id, r.tenant_id,
		           CASE WHEN c.status = 'canceled' AND (r.deadline_at IS NULL OR r.deadline_at >= now()) THEN 'canceled' ELSE 'failed' END AS status,
		           CASE WHEN r.executor = 'builtin' THEN '`+aianalysis.ErrorTimeout+`'
		                WHEN r.deadline_at < now() OR c.status = 'expired' THEN '`+aianalysis.ErrorDeadlineExceeded+`'
		                WHEN c.status = 'failed' THEN '`+aianalysis.ErrorWorkerError+`'
		                WHEN c.status = 'canceled' THEN '`+aianalysis.ErrorJobCanceled+`'
		                ELSE '`+aianalysis.ErrorWorkerUnavailable+`' END AS code
		    FROM ai_runs r
		    LEFT JOIN commands c ON c.tenant_id = r.tenant_id AND c.id = r.command_id
		    WHERE (r.executor IN ('platform_worker', 'tenant_worker') OR r.executor = 'builtin' AND r.deadline_at < now())
		      AND r.status IN ('queued', 'running', 'waiting_tool', 'waiting_approval')
		      AND (r.deadline_at < now()
		           OR c.status IN ('failed', 'expired', 'canceled')
		           OR (r.command_id IS NOT NULL AND c.id IS NULL))
		    ORDER BY r.deadline_at NULLS FIRST
		    LIMIT $1
		    FOR UPDATE OF r SKIP LOCKED
		)
		UPDATE ai_runs r SET status = due.status, error_code = due.code, completed_at = now(), updated_at = now()
		FROM due
		WHERE r.tenant_id = due.tenant_id AND r.id = due.id
		  AND r.status IN ('queued', 'running', 'waiting_tool', 'waiting_approval')
		RETURNING r.id, r.tenant_id, r.command_id, r.status, r.error_code`, limit)
	if err != nil {
		return nil, fmt.Errorf("settle worker runs: %w", err)
	}
	defer rows.Close()
	var out []aianalysis.SettledRun
	for rows.Next() {
		var (
			s   aianalysis.SettledRun
			cmd sql.NullString
		)
		if err := rows.Scan(&s.ID, &s.TenantID, &cmd, &s.Status, &s.ErrorCode); err != nil {
			return nil, fmt.Errorf("scan settled worker run: %w", err)
		}
		s.CommandID = nullIDFromString(cmd)
		out = append(out, s)
	}
	return out, rows.Err()
}

// notGivenWork leaves out work a person gave to an agent of their own.
const notGivenWork = `(executor <> 'external' OR ai_agent_id IS NOT NULL)`

// GetRun reads one run of the tenant. Work a person gave to an agent of their
// own is not among them: it says why it ended, and that can be about the rights
// of its giver (AIAgentWorkRepository.OfFinding leaves that out).
func (r *AIAnalysisRepository) GetRun(ctx context.Context, tenantID, id shared.ID) (*aianalysis.Run, error) {
	run, err := scanAIRun(r.db.QueryRowContext(ctx, `SELECT `+aiRunColumns+` FROM ai_runs WHERE tenant_id = $1 AND id = $2 AND `+notGivenWork, tenantID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, aianalysis.ErrRunNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get ai run: %w", err)
	}
	return run, nil
}

// ListRunsBySubject lists a subject's runs, newest first. Work a person gave to
// an agent of their own has a list of its own (AIAgentWorkRepository.OfFinding).
func (r *AIAnalysisRepository) ListRunsBySubject(ctx context.Context, tenantID shared.ID, subjectType aianalysis.SubjectType, subjectID shared.ID, limit int) ([]*aianalysis.Run, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := r.db.QueryContext(ctx, `SELECT `+aiRunColumns+` FROM ai_runs
		WHERE tenant_id = $1 AND subject_type = $2 AND subject_id = $3 AND NOT shadow
		  AND `+notGivenWork+`
		ORDER BY created_at DESC, id DESC LIMIT $4`, tenantID, subjectType, subjectID, limit)
	if err != nil {
		return nil, fmt.Errorf("list ai runs: %w", err)
	}
	defer rows.Close()
	var out []*aianalysis.Run
	for rows.Next() {
		run, err := scanAIRun(rows)
		if err != nil {
			return nil, fmt.Errorf("scan ai run: %w", err)
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

// Usage counts an AI agent's runs and tokens since a moment.
func (r *AIAnalysisRepository) Usage(ctx context.Context, tenantID, aiAgentID shared.ID, since time.Time) (int, int, error) {
	var runs, tokens int
	if err := r.db.QueryRowContext(ctx, `
		SELECT count(*), COALESCE(sum(tokens_in::bigint + tokens_out), 0)
		FROM ai_runs WHERE tenant_id = $1 AND ai_agent_id = $2 AND created_at >= $3`,
		tenantID, aiAgentID, since).Scan(&runs, &tokens); err != nil {
		return 0, 0, fmt.Errorf("ai agent usage: %w", err)
	}
	return runs, tokens, nil
}

func scanAIRun(row rowScanner) (*aianalysis.Run, error) {
	var (
		run         aianalysis.Run
		aiAgent     sql.NullString
		duration    sql.NullInt64
		triggeredBy sql.NullString
		deadline    sql.NullTime
		started     sql.NullTime
		completed   sql.NullTime
		sent        pq.StringArray
		withheld    pq.StringArray
		acc         []byte
		legacy      []byte
		sensor      sql.NullString
		command     sql.NullString
		rowVersion  sql.NullInt64
		outcome     string
		actionLog   []byte
	)
	if err := row.Scan(&run.ID, &run.TenantID, &aiAgent, &run.UseCase, &run.Kind, &run.SubjectType, &run.SubjectID,
		&run.Executor, &run.Status, &run.DataClass, &sent, &withheld, &run.BundleDigest, &run.PromptTemplateID,
		&run.PromptTemplateDigest, &run.OutputSchema, &run.Provider, &run.Model, &run.Steps, &run.ToolCalls,
		&run.Actions, &run.TokensIn, &run.TokensOut, &run.CostMicroUSD, &duration, &run.ErrorCode, &triggeredBy,
		&run.Trigger, &acc, &legacy, &deadline, &started, &completed, &run.CreatedAt,
		&sensor, &command, &run.ResultDigest, &run.InjectionSuspected,
		&rowVersion, &run.ModelFamily, &outcome, &actionLog); err != nil {
		return nil, err
	}
	if rowVersion.Valid {
		v := rowVersion.Int64
		run.SubjectRowVersion = &v
	}
	run.Outcome = aianalysis.RunOutcome(outcome)
	if len(actionLog) > 0 {
		if err := json.Unmarshal(actionLog, &run.ActionLog); err != nil {
			return nil, fmt.Errorf("decode action log: %w", err)
		}
	}
	run.AIAgentID = nullIDFromString(aiAgent)
	run.SensorID, run.CommandID = nullIDFromString(sensor), nullIDFromString(command)
	run.FieldsSent, run.FieldsWithheld = sent, withheld
	if duration.Valid {
		d := int(duration.Int64)
		run.DurationMS = &d
	}
	run.TriggeredBy = nullIDFromString(triggeredBy)
	if len(acc) > 0 {
		if err := json.Unmarshal(acc, &run.Accountable); err != nil {
			return nil, fmt.Errorf("decode accountable: %w", err)
		}
	}
	if len(legacy) > 0 {
		if err := json.Unmarshal(legacy, &run.LegacyOutput); err != nil {
			return nil, fmt.Errorf("decode legacy output: %w", err)
		}
	}
	run.DeadlineAt = nullTimeValue(deadline)
	run.StartedAt = nullTimeValue(started)
	run.CompletedAt = nullTimeValue(completed)
	return &run, nil
}

func nullIDFromString(ns sql.NullString) *shared.ID {
	if !ns.Valid {
		return nil
	}
	id, err := shared.IDFromString(ns.String)
	if err != nil {
		return nil
	}
	return &id
}

// nullInt64Ptr is a nullable bigint parameter.
func nullInt64Ptr(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

// ClaimWorkerResult marks a live worker run as taking the result of its
// analysis job: only the run bound to commandID, still queued or running,
// within its deadline and without a result yet. It sets the run running on
// the worker that returned the result (sensorID) with the result's digest,
// in one statement, so exactly one caller applies a result once.
func (r *AIAnalysisRepository) ClaimWorkerResult(ctx context.Context, tenantID, runID, commandID, sensorID shared.ID, digest string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE ai_runs SET status = 'running', sensor_id = $4, result_digest = $5,
		       started_at = COALESCE(started_at, now()), updated_at = now()
		WHERE tenant_id = $1 AND id = $2 AND command_id = $3
		  AND executor IN ('platform_worker', 'tenant_worker')
		  AND status IN ('queued', 'running') AND result_digest IS NULL
		  AND (deadline_at IS NULL OR deadline_at >= now())`,
		tenantID, runID, commandID, sensorID, digest)
	if err != nil {
		return false, fmt.Errorf("claim ai worker result: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// PendingWorkerResults lists, across organizations (a system job), up to
// limit live worker runs whose analysis job completed but whose result was
// not taken yet (the request that completed the job ended before it
// applied the result). Each is returned with its own tenant and job.
func (r *AIAnalysisRepository) PendingWorkerResults(ctx context.Context, limit int) ([]aianalysis.PendingResult, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT r.tenant_id, r.command_id
		FROM ai_runs r
		JOIN commands c ON c.tenant_id = r.tenant_id AND c.id = r.command_id
		WHERE r.executor IN ('platform_worker', 'tenant_worker')
		  AND r.status IN ('queued', 'running') AND r.result_digest IS NULL
		  AND (r.deadline_at IS NULL OR r.deadline_at >= now())
		  AND c.type = 'analyze' AND c.status = 'completed'
		ORDER BY r.deadline_at NULLS FIRST
		LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending ai worker results: %w", err)
	}
	defer rows.Close()
	var out []aianalysis.PendingResult
	for rows.Next() {
		var p aianalysis.PendingResult
		if err := rows.Scan(&p.TenantID, &p.CommandID); err != nil {
			return nil, fmt.Errorf("scan pending ai worker result: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
