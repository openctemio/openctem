package postgres

// CI coverage, alerts and stale sources (docs/rfcs/RFC-051-ci-runner-identity-and-gate.md
// §10.6, migration 001099). Every query is tenant-scoped except
// PipelineTenantsForPlatform (the alert job's tenant list).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ cirun.CoverageRepository = (*CIRunRepository)(nil)

// repositoryCapabilities are the tool capabilities coverage counts.
const repositoryCapabilities = `('sast', 'sca', 'secrets', 'iac')`

// ListRepositories returns the tenant's repository assets within a data
// scope, by name, at most limit.
func (r *CIRunRepository) ListRepositories(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]cirun.RepositoryRef, error) {
	args := []any{tenantID.String()}
	var cond string
	cond, args = dataScopeCond("a.id", scope, args)
	args = append(args, limit)
	rows, err := r.db.QueryContext(ctx, `SELECT a.id, a.name, a.criticality FROM assets a
		WHERE a.tenant_id = $1 AND a.asset_type = 'repository' AND a.deleted_at IS NULL AND `+cond+
		fmt.Sprintf(` ORDER BY a.name, a.id LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []cirun.RepositoryRef{}
	for rows.Next() {
		var ref cirun.RepositoryRef
		var id string
		if err := rows.Scan(&id, &ref.Name, &ref.Criticality); err != nil {
			return nil, err
		}
		ref.ID, _ = shared.IDFromString(id)
		out = append(out, ref)
	}
	return out, rows.Err()
}

// CoverageObservations returns, per repository and capability, the newest
// observation by a pipeline (non-fork default-branch runs) and by a daemon
// scan (a completed command whose report touched the repository), since a
// time. An observation is a scan that did the capability (ci_scan_evidence.go)
// and did not fail; Unknown marks the last scan of a pipeline or a scanner
// that could have done it and did not say.
func (r *CIRunRepository) CoverageObservations(ctx context.Context, tenantID shared.ID, since time.Time) ([]cirun.CoverageObservation, error) {
	out := []cirun.CoverageObservation{}
	rows, err := r.db.QueryContext(ctx, `
		WITH `+ciToolKindsCTE+`, seen AS (
			SELECT r.repository_asset_id AS asset, r.pipeline_id AS pipeline, r.created_at AS at, tl.t AS label, tk.kinds,
				r.failed_capabilities || r.carried_failed_capabilities AS failed,
				row_number() OVER (PARTITION BY r.pipeline_id, lower(tl.t->>'name') ORDER BY r.created_at DESC) = 1 AS last
			FROM ci_runs r
			CROSS JOIN LATERAL jsonb_array_elements(r.tools) AS tl(t)
			LEFT JOIN tool_kinds tk ON tk.name = lower(tl.t->>'name')
			WHERE r.tenant_id = $1 AND NOT r.fork AND r.is_default_branch AND r.created_at >= $2
		), judged AS (
			SELECT s.asset, s.pipeline, s.at, k.kind, `+ciKindDoneSQL("s.label", "s.kinds", "k.kind")+` AS done,
				s.last AND `+ciKindUnknownSQL("s.label", "s.kinds", "k.kind")+` AS unknown
			FROM seen s CROSS JOIN unnest(ARRAY['sast', 'sca', 'secrets', 'iac']) AS k(kind)
			WHERE k.kind <> ALL(s.failed)
		)
		SELECT DISTINCT ON (j.asset, j.kind, j.done) j.asset, j.kind, j.at, j.pipeline, p.workflow_path, NOT j.done
		FROM judged j JOIN ci_pipelines p ON p.tenant_id = $1 AND p.id = j.pipeline
		WHERE j.done OR j.unknown
		ORDER BY j.asset, j.kind, j.done, j.at DESC`, tenantID.String(), since)
	if err != nil {
		return nil, fmt.Errorf("pipeline observations: %w", err)
	}
	for rows.Next() {
		var o cirun.CoverageObservation
		var asset, capability, pipeline string
		if err := scanNullAsZero(rows, &asset, &capability, &o.At, &pipeline, &o.SourceName, &o.Unknown); err != nil {
			_ = rows.Close()
			return nil, err
		}
		o.RepositoryAssetID, _ = shared.IDFromString(asset)
		o.Capability = cirun.Capability(capability)
		o.SourceKind = cirun.SourcePipeline
		if id, err := shared.IDFromString(pipeline); err == nil {
			o.PipelineID = &id
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	// A daemon scan: a completed run of a sensor's command whose report
	// (protocol v2) touched the repository, by what the report's header says.
	rows, err = r.db.QueryContext(ctx, `
		WITH `+ciToolKindsCTE+`, seen AS (
			SELECT a.id AS asset, ir.committed_at AS at, ir.tool_name AS tool, `+reportLabelSQL("ir.header", "ir.tool_name")+` AS label, tk.kinds,
				row_number() OVER (PARTITION BY a.id, lower(ir.tool_name) ORDER BY ir.committed_at DESC) = 1 AS last
			FROM ingest_reports ir
			JOIN commands c ON c.tenant_id = ir.tenant_id AND c.id = ir.command_id AND c.status = 'completed'
			CROSS JOIN LATERAL unnest(ir.touched_asset_ids) AS ta(asset_id)
			JOIN assets a ON a.tenant_id = ir.tenant_id AND a.id = ta.asset_id AND a.asset_type = 'repository'
			LEFT JOIN tool_kinds tk ON tk.name = lower(ir.tool_name)
			WHERE ir.tenant_id = $1 AND ir.state = 'completed' AND ir.committed_at >= $2
		), judged AS (
			SELECT s.asset, s.at, s.tool, k.kind, `+ciKindDoneSQL("s.label", "s.kinds", "k.kind")+` AS done,
				s.last AND `+ciKindUnknownSQL("s.label", "s.kinds", "k.kind")+` AS unknown
			FROM seen s CROSS JOIN unnest(ARRAY['sast', 'sca', 'secrets', 'iac']) AS k(kind)
		)
		SELECT DISTINCT ON (asset, kind, done) asset, kind, at, tool, NOT done
		FROM judged WHERE done OR unknown
		ORDER BY asset, kind, done, at DESC`, tenantID.String(), since)
	if err != nil {
		return nil, fmt.Errorf("scan observations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var o cirun.CoverageObservation
		var asset, capability string
		if err := rows.Scan(&asset, &capability, &o.At, &o.SourceName, &o.Unknown); err != nil {
			return nil, err
		}
		o.RepositoryAssetID, _ = shared.IDFromString(asset)
		o.Capability = cirun.Capability(capability)
		o.SourceKind = cirun.SourceScan
		out = append(out, o)
	}
	return out, rows.Err()
}

// ExpectedScanGaps returns the capabilities the run's repository is expected
// to report (an empty expectation means every capability) that no run of the
// same pipeline did, in display order, and what is known of each
// (cirun.ScanGap). Runs of one pipeline: same pipeline, pipeline number and
// commit, all from signed tokens. Tenant-scoped on the runs, the expectation
// and the tenant's tools.
func (r *CIRunRepository) ExpectedScanGaps(ctx context.Context, tenantID, runID shared.ID) ([]cirun.ScanGap, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH `+ciToolKindsCTE+`, run AS (
			SELECT r.*, CASE WHEN cardinality(x.capabilities) = 0
				THEN ARRAY['sast', 'sca', 'secrets', 'iac']::text[] ELSE x.capabilities::text[] END AS expected
			FROM ci_runs r
			JOIN ci_coverage_expectations x ON x.tenant_id = r.tenant_id AND x.repository_asset_id = r.repository_asset_id
			WHERE r.tenant_id = $1 AND r.id = $2
		), runs AS (
			SELECT true AS own, run.tools, run.failed_capabilities || run.carried_failed_capabilities AS failed FROM run
			UNION ALL
			SELECT false, s.tools, s.failed_capabilities || s.carried_failed_capabilities
			FROM run JOIN ci_runs s ON s.tenant_id = $1 AND s.pipeline_id = run.pipeline_id
				AND s.created_at > run.created_at - INTERVAL '7 days'
				AND s.external_run_id = run.external_run_id AND s.commit_sha = run.commit_sha AND s.fork = run.fork AND s.id <> run.id
			WHERE run.external_run_id <> ''
		), labels AS (
			SELECT runs.own, runs.failed, tl.t AS label, tk.kinds
			FROM runs CROSS JOIN LATERAL jsonb_array_elements(runs.tools) AS tl(t)
			LEFT JOIN tool_kinds tk ON tk.name = lower(tl.t->>'name')
		), judged AS (
			SELECT e.kind, run.aggregate,
				COALESCE(bool_or(e.kind <> ALL(l.failed) AND `+ciKindDoneSQL("l.label", "l.kinds", "e.kind")+`), false) AS done,
				COALESCE(min(l.label->>'name') FILTER (WHERE `+ciKindUnknownSQL("l.label", "l.kinds", "e.kind")+`), '') AS silent,
				COALESCE(bool_or(l.own AND e.kind = ANY(l.kinds)), false) AS able
			FROM run CROSS JOIN LATERAL unnest(run.expected) AS e(kind) LEFT JOIN labels l ON true
			GROUP BY e.kind, run.aggregate
		)
		SELECT kind, CASE WHEN silent <> '' THEN '`+cirun.ScanGapNotStated+`'
			WHEN able AND NOT aggregate THEN '`+cirun.ScanGapNotSeenYet+`' ELSE '`+cirun.ScanGapMissing+`' END, silent
		FROM judged WHERE NOT done
		ORDER BY array_position(ARRAY['sast', 'sca', 'secrets', 'iac']::text[], kind)`,
		tenantID.String(), runID.String())
	if err != nil {
		return nil, fmt.Errorf("expected scan gaps: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []cirun.ScanGap
	for rows.Next() {
		var g cirun.ScanGap
		if err := rows.Scan(&g.Capability, &g.State, &g.Tool); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ListExpectations returns the tenant's expected repositories.
func (r *CIRunRepository) ListExpectations(ctx context.Context, tenantID shared.ID) (map[shared.ID]cirun.Expectation, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT repository_asset_id, capabilities, created_by, created_at, updated_at
		FROM ci_coverage_expectations WHERE tenant_id = $1`, tenantID.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[shared.ID]cirun.Expectation{}
	for rows.Next() {
		var e cirun.Expectation
		var asset string
		var caps []string
		var by sql.NullString
		if err := rows.Scan(&asset, pq.Array(&caps), &by, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		e.TenantID = tenantID
		e.RepositoryAssetID, _ = shared.IDFromString(asset)
		for _, c := range caps {
			e.Capabilities = append(e.Capabilities, cirun.Capability(c))
		}
		e.CreatedBy = parseOptID(by)
		out[e.RepositoryAssetID] = e
	}
	return out, rows.Err()
}

// UpsertExpectation marks a repository as expected (or changes its
// capabilities).
func (r *CIRunRepository) UpsertExpectation(ctx context.Context, e *cirun.Expectation) error {
	caps := make([]string, 0, len(e.Capabilities))
	for _, c := range e.Capabilities {
		caps = append(caps, string(c))
	}
	_, err := r.db.ExecContext(ctx, `INSERT INTO ci_coverage_expectations (tenant_id, repository_asset_id, capabilities,
		created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $5)
		ON CONFLICT (tenant_id, repository_asset_id) DO UPDATE SET capabilities = EXCLUDED.capabilities, updated_at = EXCLUDED.updated_at`,
		e.TenantID.String(), e.RepositoryAssetID.String(), pq.Array(caps), nullID(e.CreatedBy), e.UpdatedAt)
	return err
}

// DeleteExpectation removes a repository's expectation.
func (r *CIRunRepository) DeleteExpectation(ctx context.Context, tenantID, assetID shared.ID) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM ci_coverage_expectations WHERE tenant_id = $1 AND repository_asset_id = $2`,
		tenantID.String(), assetID.String())
	if err != nil {
		return err
	}
	return requireOneRow(res, cirun.ErrExpectationNotFound)
}

// RepositoryExists reports whether the asset is one of the tenant's
// repositories.
func (r *CIRunRepository) RepositoryExists(ctx context.Context, tenantID, assetID shared.ID) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM assets WHERE tenant_id = $1 AND id = $2
		AND asset_type = 'repository' AND deleted_at IS NULL)`, tenantID.String(), assetID.String()).Scan(&ok)
	return ok, err
}

// ListAlertState returns the alerts firing for the tenant.
func (r *CIRunRepository) ListAlertState(ctx context.Context, tenantID shared.ID) ([]cirun.AlertState, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT subject_id, kind, fired_at FROM ci_alert_state WHERE tenant_id = $1`,
		tenantID.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []cirun.AlertState{}
	for rows.Next() {
		var s cirun.AlertState
		var subject, kind string
		if err := rows.Scan(&subject, &kind, &s.FiredAt); err != nil {
			return nil, err
		}
		s.SubjectID, _ = shared.IDFromString(subject)
		s.Kind = cirun.AlertKind(kind)
		out = append(out, s)
	}
	return out, rows.Err()
}

// FireAlert records an alert; false when it was already firing (no new
// notification).
func (r *CIRunRepository) FireAlert(ctx context.Context, tenantID shared.ID, a cirun.Alert, at time.Time) (bool, error) {
	detail, err := json.Marshal(a.Detail)
	if err != nil || a.Detail == nil {
		detail = []byte(`{}`)
	}
	res, err := r.db.ExecContext(ctx, `INSERT INTO ci_alert_state (tenant_id, subject_id, kind, fired_at, detail)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
		tenantID.String(), a.SubjectID.String(), string(a.Kind), at, detail)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// TokenRefusalsSince counts the tenant's ci_run.token_refused audit records
// since the time (idx_audit_logs_tenant_logged_at).
func (r *CIRunRepository) TokenRefusalsSince(ctx context.Context, tenantID shared.ID, since time.Time) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs
		WHERE tenant_id = $1 AND logged_at > $2 AND action = 'ci_run.token_refused'`, tenantID.String(), since).Scan(&n)
	return n, err
}

// tokenRefusalColumns are the columns of a refused exchange's audit record.
const tokenRefusalColumns = `id, logged_at, COALESCE(resource_name, ''), COALESCE(metadata->>'provider', ''),
	COALESCE(metadata->>'ref', ''), COALESCE(metadata->>'event', ''),
	COALESCE(metadata->'reasons', '[]'::jsonb), COALESCE(message, ''),
	COALESCE(metadata->>'issuer', ''), COALESCE(metadata->>'owner', ''),
	COALESCE(metadata->>'environment', ''), COALESCE(metadata->>'workflow_definition', ''),
	COALESCE(metadata->'configs', '[]'::jsonb), COALESCE(metadata->'claims', 'null'::jsonb)`

func scanTokenRefusal(sc interface{ Scan(...any) error }) (cirun.TokenRefusal, error) {
	var (
		t       cirun.TokenRefusal
		reasons []byte
		configs []byte
		claims  []byte
	)
	if err := sc.Scan(&t.ID, &t.At, &t.Repository, &t.Provider, &t.Ref, &t.Event, &reasons, &t.Message,
		&t.Issuer, &t.Owner, &t.Environment, &t.WorkflowDefinition, &configs, &claims); err != nil {
		return t, err
	}
	_ = json.Unmarshal(reasons, &t.Reasons)
	_ = json.Unmarshal(configs, &t.Configs)
	// A record that does not decode is judged as an old one (unknown).
	var kept cirun.RefusedClaims
	if json.Unmarshal(claims, &kept) == nil && kept.V > 0 {
		t.Claims = &kept
	}
	return t, nil
}

// RecentTokenRefusals lists the tenant's latest refused CI token exchanges
// from the audit log, newest first.
func (r *CIRunRepository) RecentTokenRefusals(ctx context.Context, tenantID shared.ID, limit int) ([]cirun.TokenRefusal, error) {
	if limit <= 0 || limit > cirun.MaxTokenRefusals {
		limit = cirun.MaxTokenRefusals
	}
	rows, err := r.db.QueryContext(ctx, `SELECT `+tokenRefusalColumns+`
		FROM audit_logs WHERE tenant_id = $1 AND action = 'ci_run.token_refused'
		ORDER BY logged_at DESC LIMIT $2`, tenantID.String(), limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []cirun.TokenRefusal{}
	for rows.Next() {
		t, err := scanTokenRefusal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// TokenRefusal reads one refused exchange of the tenant by its audit record
// id (tenant-scoped: another tenant's id is not found).
func (r *CIRunRepository) TokenRefusal(ctx context.Context, tenantID, id shared.ID) (*cirun.TokenRefusal, error) {
	t, err := scanTokenRefusal(r.db.QueryRowContext(ctx, `SELECT `+tokenRefusalColumns+`
		FROM audit_logs WHERE tenant_id = $1 AND id = $2 AND action = 'ci_run.token_refused'`,
		tenantID.String(), id.String()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, cirun.ErrTokenRefusalNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ClearAlert ends a firing alert (its condition no longer holds).
func (r *CIRunRepository) ClearAlert(ctx context.Context, tenantID, subjectID shared.ID, kind cirun.AlertKind) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM ci_alert_state WHERE tenant_id = $1 AND subject_id = $2 AND kind = $3`,
		tenantID.String(), subjectID.String(), string(kind))
	return err
}

// PipelineTenantsForPlatform lists the tenants that have CI pipelines or a
// CI trust configuration (the alert job walks them one by one; every later
// query is tenant-scoped).
func (r *CIRunRepository) PipelineTenantsForPlatform(ctx context.Context) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT tenant_id FROM ci_pipelines UNION SELECT tenant_id FROM ci_trust_configs`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []shared.ID{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		if id, err := shared.IDFromString(s); err == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// soleSourceFindings selects the open findings on the pipeline's repository
// that only this pipeline reported: its runs sighted the fingerprint, no
// other pipeline did in the coverage window, and nothing saw the finding
// after the pipeline's last run (another source would have moved
// last_seen_at). Findings from people (pentest, manual, bug bounty, red team)
// are never touched. $1 tenant, $2 pipeline, $3 asset, $4 last run (nullable).
const soleSourceFindings = `
	f.tenant_id = $1 AND f.asset_id = $3
	AND f.source NOT IN ` + coverageProtectedSources + `
	AND EXISTS (SELECT 1 FROM ci_run_findings rf JOIN ci_runs r ON r.tenant_id = rf.tenant_id AND r.id = rf.run_id
		WHERE rf.tenant_id = $1 AND rf.fingerprint = f.fingerprint AND r.pipeline_id = $2)
	AND NOT EXISTS (SELECT 1 FROM ci_run_findings rf JOIN ci_runs r ON r.tenant_id = rf.tenant_id AND r.id = rf.run_id
		WHERE rf.tenant_id = $1 AND rf.fingerprint = f.fingerprint AND r.pipeline_id IS DISTINCT FROM $2
		  AND r.created_at >= NOW() - interval '90 days')
	AND ($4::timestamptz IS NULL OR f.last_seen_at IS NULL OR f.last_seen_at <= $4::timestamptz + interval '1 hour')`

func scanIDs(rows *sql.Rows) ([]shared.ID, error) {
	defer func() { _ = rows.Close() }()
	out := []shared.ID{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		if id, err := shared.IDFromString(s); err == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// MarkStaleSourceFindings marks the open findings only this (stale or
// archived) pipeline reported stale (observation_state): not fixed, not
// current; the status stays. A sighting makes them present again.
func (r *CIRunRepository) MarkStaleSourceFindings(ctx context.Context, tenantID shared.ID, p *cirun.Pipeline) ([]shared.ID, error) {
	var ids []shared.ID
	err := r.db.withFindingTransition(ctx, findingTransition{
		Source: "ci_stale", Reason: "source_stale", ActorName: "system: CI pipeline stale",
		Message: "Not reported lately by its only CI pipeline, which went stale", Changes: map[string]any{"pipeline_id": p.ID.String()},
	}, func(tx *sql.Tx) error {
		//nolint:gosec // G202: fixed SQL fragments (lifecycle lists) and numbered placeholders only
		rows, err := tx.QueryContext(ctx, `UPDATE findings f SET observation_state = 'stale', updated_at = NOW()
			WHERE `+soleSourceFindings+` AND f.status IN `+staleFromSQL+` AND f.observation_state = 'present'
			RETURNING f.id::text`, tenantID.String(), p.ID.String(), p.RepositoryAssetID.String(), p.LastRunAt)
		if err != nil {
			return fmt.Errorf("mark stale-source findings: %w", err)
		}
		ids, err = scanIDs(rows)
		return err
	})
	return ids, err
}

// RetirePreview counts what RetirePipeline would close now, and how many of
// those a person decided to keep open.
func (r *CIRunRepository) RetirePreview(ctx context.Context, tenantID shared.ID, p *cirun.Pipeline) (closes, keptOpen int, err error) {
	//nolint:gosec // G202: fixed SQL fragments (lifecycle lists) and numbered placeholders only
	err = r.db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE `+keptOpenSQL("f")+`)
		FROM findings f WHERE `+retireClosesSQL, tenantID.String(), p.ID.String(), p.RepositoryAssetID.String(), p.LastRunAt).
		Scan(&closes, &keptOpen)
	if err != nil {
		return 0, 0, fmt.Errorf("preview pipeline retirement: %w", err)
	}
	return closes, keptOpen, nil
}

// retireClosesSQL selects the findings that close when a pipeline retires.
var retireClosesSQL = soleSourceFindings + ` AND f.status IN ` + sourceRetiredFromSQL + `
		AND NOT ` + secretFindingSQL("f")

// RetirePipeline retires a pipeline and closes the open findings only it
// reported as "source_retired", in one transaction. Secret findings stay
// open: a pipeline that no longer reports a secret has not rotated it. Returns the pipeline as
// it was and the closed finding ids.
func (r *CIRunRepository) RetirePipeline(ctx context.Context, tenantID, pipelineID shared.ID, by *shared.ID, reason string, at time.Time) (*cirun.Pipeline, []shared.ID, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := setLocalStatementTimeout(ctx, tx, timeoutBatch); err != nil {
		return nil, nil, err
	}
	p, err := scanCIPipeline(tx.QueryRowContext(ctx, `SELECT `+ciPipelineColumns+` FROM ci_pipelines
		WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID.String(), pipelineID.String()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, cirun.ErrPipelineNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if p.RetiredAt != nil {
		return nil, nil, cirun.ErrPipelineRetired
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ci_pipelines SET retired_at = $3, retired_by = $4, retire_reason = $5,
		updated_at = NOW() WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), pipelineID.String(), at, nullID(by), reason); err != nil {
		return nil, nil, err
	}
	actor := ""
	if by != nil {
		actor = by.String()
	}
	if err := setFindingTransition(ctx, tx, findingTransition{
		Source: "ci_retire", Reason: "source_retired", ActorType: "user", ActorID: actor,
		Message: "Its only CI pipeline was retired", Changes: map[string]any{"pipeline_id": pipelineID.String()},
	}); err != nil {
		return nil, nil, err
	}
	rows, err := tx.QueryContext(ctx, `UPDATE findings f SET status = 'resolved', resolution = 'source_retired',
		closure_reason = 'obsolete_source', verification = 'none', resolved_at = $5, resolved_by = $6, updated_at = NOW()
		WHERE `+retireClosesSQL+`
		RETURNING f.id::text`, tenantID.String(), pipelineID.String(), p.RepositoryAssetID.String(), p.LastRunAt, at, nullID(by))
	if err != nil {
		return nil, nil, fmt.Errorf("close retired-source findings: %w", err)
	}
	ids, err := scanIDs(rows)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return &p, ids, nil
}
