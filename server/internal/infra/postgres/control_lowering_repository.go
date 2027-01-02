package postgres

// The notice period of compensating controls
// (docs/specs/compensating-controls-and-priority.md).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/controllowering"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// ControlLoweringRepository stores the notice period on the organization row.
type ControlLoweringRepository struct{ db *sql.DB }

// NewControlLoweringRepository creates the repository.
func NewControlLoweringRepository(db *sql.DB) *ControlLoweringRepository {
	return &ControlLoweringRepository{db: db}
}

var _ controllowering.Repository = (*ControlLoweringRepository)(nil)

// ControlLoweringEndsAt is the end of the organization's notice period, or
// nil.
func (r *ControlLoweringRepository) ControlLoweringEndsAt(ctx context.Context, tenantID shared.ID) (*time.Time, error) {
	s, err := r.State(ctx, tenantID)
	return s.EndsAt, err
}

// ControlLoweringDue reports that the notice period has ended and the open
// findings are not queued yet.
func (r *ControlLoweringRepository) ControlLoweringDue(ctx context.Context, tenantID shared.ID) (bool, error) {
	s, err := r.State(ctx, tenantID)
	return s.EndsAt != nil && s.AppliedAt == nil && !time.Now().Before(*s.EndsAt), err
}

// State reads the organization's notice period.
func (r *ControlLoweringRepository) State(ctx context.Context, tenantID shared.ID) (controllowering.State, error) {
	var ends, applied sql.NullTime
	err := r.db.QueryRowContext(ctx,
		`SELECT control_lowering_ends_at, control_lowering_applied_at FROM tenants WHERE id = $1`,
		tenantID.String()).Scan(&ends, &applied)
	if errors.Is(err, sql.ErrNoRows) {
		return controllowering.State{}, nil
	}
	if err != nil {
		return controllowering.State{}, fmt.Errorf("read control lowering state: %w", err)
	}
	var s controllowering.State
	if ends.Valid {
		s.EndsAt = &ends.Time
	}
	if applied.Valid {
		s.AppliedAt = &applied.Time
	}
	return s, nil
}

// ListToNotify answers the organizations owed a notice.
func (r *ControlLoweringRepository) ListToNotify(ctx context.Context, now time.Time, lead time.Duration, limit int) ([]shared.ID, error) {
	return r.ids(ctx, `
		SELECT id FROM tenants
		WHERE control_lowering_ends_at > $1 AND control_lowering_applied_at IS NULL
		  AND (control_lowering_noticed_at IS NULL
		       OR (control_lowering_reminded_at IS NULL AND control_lowering_ends_at <= $2))
		ORDER BY control_lowering_ends_at, id LIMIT $3`, now, now.Add(lead), limit)
}

// ListDue answers the organizations whose end date has passed and whose
// findings are not queued yet.
func (r *ControlLoweringRepository) ListDue(ctx context.Context, now time.Time, limit int) ([]shared.ID, error) {
	return r.ids(ctx, `
		SELECT id FROM tenants
		WHERE control_lowering_ends_at <= $1 AND control_lowering_applied_at IS NULL
		ORDER BY control_lowering_ends_at, id LIMIT $2`, now, limit)
}

// Admins answers the organization's active owners and administrators.
func (r *ControlLoweringRepository) Admins(ctx context.Context, tenantID shared.ID) ([]shared.ID, error) {
	return r.ids(ctx, `
		SELECT DISTINCT m.user_id FROM tenant_members m
		JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		WHERE m.tenant_id = $1 AND m.status = 'active' AND ver.role IN ('owner', 'admin')
		ORDER BY m.user_id LIMIT 200`, tenantID.String())
}

func (r *ControlLoweringRepository) ids(ctx context.Context, query string, args ...any) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("control lowering query: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan control lowering row: %w", err)
		}
		id, err := shared.IDFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("parse id: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// secretOnControlledAssetSQL is true when the organization $1 has an open
// leaked secret on an asset with a control in effect: the old rule may have
// ranked it one class lower.
var secretOnControlledAssetSQL = `
	SELECT EXISTS (
		SELECT 1 FROM findings f
		JOIN compensating_control_assets cca ON cca.asset_id = f.asset_id
		JOIN compensating_controls cc ON cc.id = cca.control_id
		WHERE f.tenant_id = $1 AND cc.tenant_id = $1 AND f.finding_type = 'secret'
		  AND ` + vulnerability.OpenStatusSQL("f.status") + `
		  AND cc.status = 'active' AND cc.test_result = 'pass' AND cc.last_tested_at IS NOT NULL
		  AND cc.expires_at > now() AND cc.reduction_factor >= 0.25)`

// recordControlRuleSQL records the change and queues the open findings
// (scoring_record_tenant_change, as a settings change does).
const recordControlRuleSQL = `SELECT scoring_record_tenant_change($1, 'finding_priority', 'control_rule', $2)`

// ClaimNotice marks the first notice; leaked secrets stop being lowered then.
func (r *ControlLoweringRepository) ClaimNotice(ctx context.Context, tenantID shared.ID, now time.Time) (bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Queuing reads every open finding of the organization.
	if err := setLocalStatementTimeout(ctx, tx, timeoutHeavy); err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE tenants SET control_lowering_noticed_at = $2
		WHERE id = $1 AND control_lowering_noticed_at IS NULL
		  AND control_lowering_applied_at IS NULL AND control_lowering_ends_at > $2`,
		tenantID.String(), now)
	if err != nil {
		return false, fmt.Errorf("mark control lowering notice: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	var secrets bool
	if err := tx.QueryRowContext(ctx, secretOnControlledAssetSQL, tenantID.String()).Scan(&secrets); err != nil {
		return false, fmt.Errorf("find leaked secrets on controlled assets: %w", err)
	}
	if secrets {
		if _, err := tx.ExecContext(ctx, recordControlRuleSQL, tenantID.String(),
			"Compensating controls no longer lower leaked secrets"); err != nil {
			return false, fmt.Errorf("queue leaked secrets: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit: %w", err)
	}
	return true, nil
}

// ClaimReminder marks the reminder, not within a day of the first notice.
func (r *ControlLoweringRepository) ClaimReminder(ctx context.Context, tenantID shared.ID, now time.Time, lead time.Duration) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE tenants SET control_lowering_reminded_at = $2
		WHERE id = $1 AND control_lowering_reminded_at IS NULL AND control_lowering_applied_at IS NULL
		  AND control_lowering_noticed_at <= $3
		  AND control_lowering_ends_at > $2 AND control_lowering_ends_at <= $4`,
		tenantID.String(), now, now.Add(-24*time.Hour), now.Add(lead))
	if err != nil {
		return false, fmt.Errorf("mark control lowering reminder: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// Apply queues the organization's open findings once. The row lock makes a
// second server or a second click wait and then find the work done.
func (r *ControlLoweringRepository) Apply(ctx context.Context, tenantID shared.ID, now time.Time, force bool) (bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setLocalStatementTimeout(ctx, tx, timeoutHeavy); err != nil {
		return false, err
	}
	var ends, applied sql.NullTime
	err = tx.QueryRowContext(ctx, `
		SELECT control_lowering_ends_at, control_lowering_applied_at FROM tenants
		WHERE id = $1 FOR NO KEY UPDATE`, tenantID.String()).Scan(&ends, &applied)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lock organization: %w", err)
	}
	if !ends.Valid || applied.Valid || (!force && ends.Time.After(now)) {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, recordControlRuleSQL, tenantID.String(),
		"Compensating controls no longer lower finding priority"); err != nil {
		return false, fmt.Errorf("record control rule change: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE tenants SET control_lowering_applied_at = $2,
			control_lowering_ends_at = LEAST(control_lowering_ends_at, $2)
		WHERE id = $1`, tenantID.String(), now); err != nil {
		return false, fmt.Errorf("mark control rule applied: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit: %w", err)
	}
	return true, nil
}
