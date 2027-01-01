package postgres

// Findings reported fixed whose check is not queued yet: durable_jobs rows of
// kind finding_recheck (server/docs/architecture/durable-jobs.md), written with
// the status change and served by the retest scheduler.

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Hold marks the findings of ids that are fix_applied as reported fixed now.
func (r *FindingRetestRepository) Hold(ctx context.Context, tenantID shared.ID, ids []shared.ID) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO durable_jobs (tenant_id, kind, subject_id)
		SELECT f.tenant_id, $2, f.id FROM findings f
		WHERE f.tenant_id = $1 AND f.id = ANY($3::uuid[]) AND f.status = $4
		ON CONFLICT (kind, subject_id) WHERE status = 'pending'
		DO UPDATE SET created_at = now(), next_attempt_at = now()
		WHERE durable_jobs.tenant_id = EXCLUDED.tenant_id`,
		tenantID.String(), string(durablejob.KindFindingRecheck), pq.Array(uuidStrings(ids)),
		string(vulnerability.FindingStatusFixApplied))
	if err != nil {
		return fmt.Errorf("hold re-checks: %w", err)
	}
	return nil
}

// Release removes the markers of ids: their check is queued or will not run.
func (r *FindingRetestRepository) Release(ctx context.Context, tenantID shared.ID, ids []shared.ID) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `
		DELETE FROM durable_jobs WHERE tenant_id = $1 AND kind = $2 AND subject_id = ANY($3::uuid[])`,
		tenantID.String(), string(durablejob.KindFindingRecheck), pq.Array(uuidStrings(ids)))
	if err != nil {
		return fmt.Errorf("release re-checks: %w", err)
	}
	return nil
}

// CountHeld counts the findings of ids that wait for their check.
func (r *FindingRetestRepository) CountHeld(ctx context.Context, tenantID shared.ID, ids []shared.ID) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	var n int
	err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM durable_jobs
		WHERE tenant_id = $1 AND kind = $2 AND status = 'pending' AND subject_id = ANY($3::uuid[])`,
		tenantID.String(), string(durablejob.KindFindingRecheck), pq.Array(uuidStrings(ids))).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count held re-checks: %w", err)
	}
	return n, nil
}

// ClaimHeld takes up to total due markers, oldest first and at most perTenant
// of one organization, and hides them from other replicas for a moment. A
// marker younger than a minute is left to the request that wrote it.
func (r *FindingRetestRepository) ClaimHeld(ctx context.Context, perTenant, total int) ([]retest.Held, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH due AS (
			SELECT id, turn, created_at FROM (
				SELECT id, created_at,
					row_number() OVER (PARTITION BY tenant_id ORDER BY created_at, id) AS turn
				FROM durable_jobs
				WHERE kind = $1 AND status = 'pending' AND next_attempt_at <= now()
					AND created_at <= now() - INTERVAL '1 minute'
			) q
			WHERE turn <= $2
			ORDER BY turn, created_at, id
			LIMIT $3
		), claimed AS (
			UPDATE durable_jobs j SET next_attempt_at = now() + INTERVAL '50 seconds'
			FROM due WHERE j.id = due.id AND j.next_attempt_at <= now()
			RETURNING j.tenant_id, j.subject_id, j.created_at, due.turn
		)
		SELECT tenant_id, subject_id, created_at FROM claimed ORDER BY turn, created_at`,
		string(durablejob.KindFindingRecheck), perTenant, total)
	if err != nil {
		return nil, fmt.Errorf("claim held re-checks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []retest.Held
	for rows.Next() {
		var tenant, finding string
		var h retest.Held
		if err := rows.Scan(&tenant, &finding, &h.ReportedAt); err != nil {
			return nil, fmt.Errorf("scan held re-check: %w", err)
		}
		if h.TenantID, err = shared.IDFromString(tenant); err != nil {
			return nil, fmt.Errorf("held re-check tenant: %w", err)
		}
		if h.FindingID, err = shared.IDFromString(finding); err != nil {
			return nil, fmt.Errorf("held re-check finding: %w", err)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Defer leaves a marker for a later pass.
func (r *FindingRetestRepository) Defer(ctx context.Context, tenantID, findingID shared.ID) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE durable_jobs SET next_attempt_at = now() + INTERVAL '2 minutes'
		WHERE tenant_id = $1 AND kind = $2 AND subject_id = $3`,
		tenantID.String(), string(durablejob.KindFindingRecheck), findingID.String())
	if err != nil {
		return fmt.Errorf("defer re-check: %w", err)
	}
	return nil
}

// RecordNotChecked ends a wait without a check and says so on the finding.
func (r *FindingRetestRepository) RecordNotChecked(ctx context.Context, tenantID, findingID shared.ID, reason string) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			DELETE FROM durable_jobs WHERE tenant_id = $1 AND kind = $2 AND subject_id = $3`,
			tenantID.String(), string(durablejob.KindFindingRecheck), findingID.String())
		if err != nil {
			return fmt.Errorf("end held re-check: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		return insertRetestActivity(ctx, tx, tenantID, findingID, vulnerability.ActivityRetestCompleted, nil,
			map[string]any{"outcome": string(retest.OutcomeInconclusive), "reason": reason, "moved": false}, //nolint:goconst // keys of the timeline entry
			vulnerability.SourceAuto)
	})
}
