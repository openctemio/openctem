package postgres

// What the second person settings read and write beside the organization's
// settings document (server/docs/specs/second-person-settings.md).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/contentcatalog"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// SecondPersonRepository is the store of the second person settings.
type SecondPersonRepository struct{ db *DB }

// NewSecondPersonRepository creates the repository.
func NewSecondPersonRepository(db *DB) *SecondPersonRepository {
	return &SecondPersonRepository{db: db}
}

// ContentApproval is the organization's content install approval option.
func (r *SecondPersonRepository) ContentApproval(ctx context.Context, tenantID shared.ID) (contentcatalog.Settings, error) {
	st, err := NewContentCatalogRepository(r.db).GetSettings(ctx, tenantID)
	if err != nil {
		return contentcatalog.Settings{}, err
	}
	return *st, nil
}

// Apply writes the settings sections and the content approval option in one
// transaction. A value that moved since it was read is shared.ErrConflict and
// nothing is written.
func (r *SecondPersonRepository) Apply(ctx context.Context, tenantID shared.ID, sections []tenant.SettingsSectionWrite, content *tenant.ContentApprovalWrite) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		for _, w := range sections {
			if err := writeSectionCAS(ctx, tx, tenantID, w); err != nil {
				return err
			}
		}
		if content == nil {
			return nil
		}
		return writeContentApprovalCAS(ctx, tx, tenantID, *content)
	})
}

func writeSectionCAS(ctx context.Context, tx *sql.Tx, tenantID shared.ID, w tenant.SettingsSectionWrite) error {
	if !tenant.IsSettingsSection(w.Section) {
		return fmt.Errorf("%w: unknown settings section %q", shared.ErrValidation, w.Section)
	}
	next, err := json.Marshal(w.Next)
	if err != nil {
		return fmt.Errorf("marshal settings section: %w", err)
	}
	var expected any // SQL NULL: the key must be absent
	if w.ExpectedPresent {
		b, err := json.Marshal(w.Expected)
		if err != nil {
			return fmt.Errorf("marshal settings section: %w", err)
		}
		expected = string(b)
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE tenants
		SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), ARRAY[$2::text], $4::jsonb, true),
		    updated_at = NOW()
		WHERE id = $1
		  AND (COALESCE(settings, '{}'::jsonb) -> $2::text) IS NOT DISTINCT FROM $3::jsonb`,
		tenantID.String(), w.Section, expected, string(next))
	if err != nil {
		return fmt.Errorf("update settings section %s: %w", w.Section, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: settings section %s changed", shared.ErrConflict, w.Section)
	}
	return nil
}

func writeContentApprovalCAS(ctx context.Context, tx *sql.Tx, tenantID shared.ID, w tenant.ContentApprovalWrite) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO content_catalog_settings (tenant_id, require_approval) VALUES ($1, false)
		ON CONFLICT (tenant_id) DO NOTHING`, tenantID.String()); err != nil {
		return fmt.Errorf("put content catalog settings: %w", err)
	}
	var require bool
	var off sql.NullTime
	if err := tx.QueryRowContext(ctx, `
		SELECT require_approval, approval_off_at FROM content_catalog_settings WHERE tenant_id = $1 FOR UPDATE`,
		tenantID.String()).Scan(&require, &off); err != nil {
		return fmt.Errorf("lock content catalog settings: %w", err)
	}
	expectedOff := w.Expected.ApprovalOffAt
	if require != w.Expected.RequireApproval || off.Valid != (expectedOff != nil) || (off.Valid && !off.Time.Equal(*expectedOff)) {
		return fmt.Errorf("%w: content approval option changed", shared.ErrConflict)
	}
	at := time.Now().UTC()
	if w.Next.UpdatedAt != nil {
		at = *w.Next.UpdatedAt
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE content_catalog_settings
		SET require_approval = $2, approval_off_at = $3, updated_by = $4, updated_at = $5
		WHERE tenant_id = $1`,
		tenantID.String(), w.Next.RequireApproval, nullTime(w.Next.ApprovalOffAt), nullableID(w.Next.UpdatedBy), at); err != nil {
		return fmt.Errorf("put content catalog settings: %w", err)
	}
	return nil
}

// Holders counts the people, other than except, who hold permission in the
// organization. Service accounts never count: a second person is a person.
func (r *SecondPersonRepository) Holders(ctx context.Context, tenantID shared.ID, perm string, except shared.ID) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `
		SELECT count(*) FROM tenant_members m
		JOIN users u ON u.id = m.user_id
		LEFT JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		WHERE m.tenant_id = $1 AND u.kind = 'person' AND m.user_id <> $3 AND `+effectiveHolderSQL("$2"),
		tenantID.String(), perm, except.String()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count permission holders: %w", err)
	}
	return n, nil
}

// OpenRequests counts the requests waiting for a second person, by the key of
// the rule that holds them.
func (r *SecondPersonRepository) OpenRequests(ctx context.Context, tenantID shared.ID) (map[string]int, error) {
	out := map[string]int{
		tenant.SecondPersonFPApproval: 0, tenant.SecondPersonAcceptApproval: 0, tenant.SecondPersonContentInstall: 0,
	}
	var fp, accept, content int
	err := r.db.QueryRowContext(ctx, `
		SELECT
		  (SELECT count(*) FROM finding_status_approvals WHERE tenant_id = $1 AND status = 'pending' AND requested_status = 'false_positive'),
		  (SELECT count(*) FROM finding_status_approvals WHERE tenant_id = $1 AND status = 'pending' AND requested_status = 'accepted'),
		  (SELECT count(*) FROM content_install_requests WHERE tenant_id = $1 AND status = 'pending')`,
		tenantID.String()).Scan(&fp, &accept, &content)
	if err != nil {
		return nil, fmt.Errorf("count waiting requests: %w", err)
	}
	out[tenant.SecondPersonFPApproval], out[tenant.SecondPersonAcceptApproval], out[tenant.SecondPersonContentInstall] = fp, accept, content
	return out, nil
}

// Approvers lists the members who decide finding requests.
func (r *SecondPersonRepository) Approvers(ctx context.Context, tenantID shared.ID) ([]shared.ID, error) {
	all, err := NewScopeActorRepository(r.db).FindingApprovers(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]shared.ID, 0, len(all))
	for _, a := range all {
		id, err := shared.IDFromString(a.UserID)
		if err != nil {
			return nil, errors.New("approver without a user id")
		}
		out = append(out, id)
	}
	return out, nil
}

// PendingDue lists the organizations that may have a turn-off or lowering to
// write down: the caller decides which times have come.
func (r *SecondPersonRepository) PendingDue(ctx context.Context, now time.Time) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id::text FROM tenants
		WHERE settings -> 'second_person' ? 'pending_off'
		   OR settings -> 'security' ? 'high_risk_second_approver_off_at'
		   OR settings -> 'closure' ? 'pending_proof_at'
		   OR settings -> 'finding_approvals' ? 'pending_fp_approval_at'
		   OR settings -> 'finding_approvals' ? 'pending_accept_approval_at'
		UNION
		SELECT tenant_id::text FROM content_catalog_settings WHERE require_approval AND approval_off_at <= $1`, now)
	if err != nil {
		return nil, fmt.Errorf("list waiting second person changes: %w", err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
