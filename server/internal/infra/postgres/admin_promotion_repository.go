package postgres

// Promotions of existing accounts to platform administrator
// (docs/architecture/admin-promotion.md). Every state change is one
// conditional UPDATE, so a promotion is decided, expired or linked once.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AdminPromotionRepository stores admin_promotions.
type AdminPromotionRepository struct {
	db *DB
}

// NewAdminPromotionRepository creates the repository.
func NewAdminPromotionRepository(db *DB) *AdminPromotionRepository {
	return &AdminPromotionRepository{db: db}
}

var _ admin.PromotionRepository = (*AdminPromotionRepository)(nil)

const adminPromotionColumns = `p.id, p.user_id, p.email, p.role, p.token_hash, p.reason, p.requested_by,
	p.status, p.admin_id, p.linked_at, p.created_at, p.expires_at, p.decided_at`

// adminPromotionReturning is adminPromotionColumns for a RETURNING clause
// (no table alias there).
const adminPromotionReturning = `id, user_id, email, role, token_hash, reason, requested_by,
	status, admin_id, linked_at, created_at, expires_at, decided_at`

// Create stores a pending promotion.
func (r *AdminPromotionRepository) Create(ctx context.Context, p *admin.Promotion) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO admin_promotions (id, user_id, email, role, token_hash, reason, requested_by, status, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8, $9)`,
		p.ID.String(), p.UserID.String(), p.Email, string(p.Role), p.TokenHash, p.Reason,
		nullID(p.RequestedBy), p.CreatedAt, p.ExpiresAt)
	if err != nil {
		if isUniqueViolation(err) {
			return admin.ErrPromotionPending
		}
		return fmt.Errorf("create admin promotion: %w", err)
	}
	return nil
}

// GetPendingForUser returns the account's open promotion.
func (r *AdminPromotionRepository) GetPendingForUser(ctx context.Context, userID shared.ID, now time.Time) (*admin.Promotion, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT `+adminPromotionColumns+`, COALESCE(req.email, '')
		FROM admin_promotions p
		LEFT JOIN admin_users req ON req.id = p.requested_by
		WHERE p.user_id = $1 AND p.status = 'pending' AND p.expires_at > $2`,
		userID.String(), now)
	return scanAdminPromotionWithRequester(row)
}

// PendingExpiryForUser returns when the account's open promotion ends (nil:
// none). It runs with every session bootstrap: one column of one row, found
// by the partial unique index admin_promotions_one_pending.
func (r *AdminPromotionRepository) PendingExpiryForUser(ctx context.Context, userID shared.ID, now time.Time) (*time.Time, error) {
	var at time.Time
	err := r.db.QueryRowContext(ctx, `
		SELECT expires_at FROM admin_promotions
		WHERE user_id = $1 AND status = 'pending' AND expires_at > $2`,
		userID.String(), now).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read pending admin promotion: %w", err)
	}
	return &at, nil
}

// GetPendingByToken returns the open promotion of userID with this token hash.
func (r *AdminPromotionRepository) GetPendingByToken(ctx context.Context, tokenHash string, userID shared.ID, now time.Time) (*admin.Promotion, error) {
	if tokenHash == "" {
		return nil, admin.ErrPromotionNotFound
	}
	row := r.db.QueryRowContext(ctx, `
		SELECT `+adminPromotionColumns+`, COALESCE(req.email, '')
		FROM admin_promotions p
		LEFT JOIN admin_users req ON req.id = p.requested_by
		WHERE p.token_hash = $1 AND p.user_id = $2 AND p.status = 'pending' AND p.expires_at > $3`,
		tokenHash, userID.String(), now)
	return scanAdminPromotionWithRequester(row)
}

// ListPending lists the open promotions, newest first (bounded: one per account).
func (r *AdminPromotionRepository) ListPending(ctx context.Context, now time.Time) ([]*admin.Promotion, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT `+adminPromotionColumns+`, COALESCE(req.email, '')
		FROM admin_promotions p
		LEFT JOIN admin_users req ON req.id = p.requested_by
		WHERE p.status = 'pending' AND p.expires_at > $1
		ORDER BY p.created_at DESC
		LIMIT 200`, now)
	if err != nil {
		return nil, fmt.Errorf("list admin promotions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []*admin.Promotion{}
	for rows.Next() {
		p, err := scanAdminPromotionWithRequester(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Decide moves an open promotion to status (console side: canceled).
func (r *AdminPromotionRepository) Decide(ctx context.Context, id shared.ID, status admin.PromotionStatus, now time.Time) (*admin.Promotion, error) {
	if status == admin.PromotionPending {
		return nil, fmt.Errorf("%w: a decision cannot be pending", shared.ErrValidation)
	}
	row := r.db.QueryRowContext(ctx, `
		UPDATE admin_promotions SET status = $2, decided_at = $3
		WHERE id = $1 AND status = 'pending' AND expires_at > $3
		RETURNING `+adminPromotionReturning,
		id.String(), string(status), now)
	return scanAdminPromotion(row)
}

// DecideByToken moves the account's open promotion to status (accepted or
// declined). Only status and decided_at change.
func (r *AdminPromotionRepository) DecideByToken(ctx context.Context, tokenHash string, userID shared.ID, status admin.PromotionStatus, now time.Time) (*admin.Promotion, error) {
	if status != admin.PromotionAccepted && status != admin.PromotionDeclined {
		return nil, fmt.Errorf("%w: the account accepts or declines", shared.ErrValidation)
	}
	if tokenHash == "" {
		return nil, admin.ErrPromotionNotFound
	}
	row := r.db.QueryRowContext(ctx, `
		UPDATE admin_promotions SET status = $3, decided_at = $4
		WHERE token_hash = $1 AND user_id = $2 AND status = 'pending' AND expires_at > $4
		RETURNING `+adminPromotionReturning,
		tokenHash, userID.String(), string(status), now)
	return scanAdminPromotion(row)
}

// ExpireDue marks overdue open promotions as expired.
func (r *AdminPromotionRepository) ExpireDue(ctx context.Context, now time.Time) ([]*admin.Promotion, error) {
	rows, err := r.db.QueryContext(ctx, `
		UPDATE admin_promotions SET status = 'expired', decided_at = $1
		WHERE status = 'pending' AND expires_at <= $1
		RETURNING `+adminPromotionReturning, now)
	if err != nil {
		return nil, fmt.Errorf("expire admin promotions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []*admin.Promotion{}
	for rows.Next() {
		p, err := scanAdminPromotion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListAcceptedUnlinked lists accepted promotions without an administrator yet.
func (r *AdminPromotionRepository) ListAcceptedUnlinked(ctx context.Context, userID *shared.ID) ([]*admin.Promotion, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT `+adminPromotionColumns+`, COALESCE(req.email, '')
		FROM admin_promotions p
		LEFT JOIN admin_users req ON req.id = p.requested_by
		WHERE p.status = 'accepted' AND p.linked_at IS NULL AND ($1::uuid IS NULL OR p.user_id = $1::uuid)
		ORDER BY p.decided_at
		LIMIT 50`, nullID(userID))
	if err != nil {
		return nil, fmt.Errorf("list accepted admin promotions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []*admin.Promotion{}
	for rows.Next() {
		p, err := scanAdminPromotionWithRequester(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ClaimLink marks an accepted, unlinked promotion as being linked.
func (r *AdminPromotionRepository) ClaimLink(ctx context.Context, id shared.ID, now time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE admin_promotions SET linked_at = $2
		WHERE id = $1 AND status = 'accepted' AND linked_at IS NULL`, id.String(), now)
	if err != nil {
		return false, fmt.Errorf("claim admin promotion: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// ReleaseLink clears a claim whose administrator could not be created.
func (r *AdminPromotionRepository) ReleaseLink(ctx context.Context, id shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE admin_promotions SET linked_at = NULL WHERE id = $1 AND admin_id IS NULL`, id.String()); err != nil {
		return fmt.Errorf("release admin promotion: %w", err)
	}
	return nil
}

// SetAdmin records the created administrator.
func (r *AdminPromotionRepository) SetAdmin(ctx context.Context, id, adminID shared.ID) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE admin_promotions SET admin_id = $2
		WHERE id = $1 AND status = 'accepted' AND linked_at IS NOT NULL AND admin_id IS NULL`,
		id.String(), adminID.String())
	if err != nil {
		return fmt.Errorf("link admin promotion: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return admin.ErrPromotionNotFound
	}
	return nil
}

// IsPromoted reports whether an accepted promotion points at adminID.
func (r *AdminPromotionRepository) IsPromoted(ctx context.Context, adminID shared.ID) (bool, error) {
	var ok bool
	if err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM admin_promotions WHERE admin_id = $1 AND status = 'accepted')`,
		adminID.String()).Scan(&ok); err != nil {
		return false, fmt.Errorf("read admin promotion: %w", err)
	}
	return ok, nil
}

type promotionScanner interface {
	Scan(dest ...any) error
}

func scanAdminPromotion(row promotionScanner) (*admin.Promotion, error) {
	return scanAdminPromotionRow(row, false)
}

func scanAdminPromotionWithRequester(row promotionScanner) (*admin.Promotion, error) {
	return scanAdminPromotionRow(row, true)
}

func scanAdminPromotionRow(row promotionScanner, withRequester bool) (*admin.Promotion, error) {
	var (
		p                        admin.Promotion
		id, userID, role, status string
		requestedBy, adminID     sql.NullString
		linkedAt, decidedAt      sql.NullTime
		requesterEmail           string
	)
	// Two explicit Scan calls (not a slice) so the nullable-scan check sees
	// every destination type.
	var scanErr error
	if withRequester {
		scanErr = row.Scan(&id, &userID, &p.Email, &role, &p.TokenHash, &p.Reason, &requestedBy,
			&status, &adminID, &linkedAt, &p.CreatedAt, &p.ExpiresAt, &decidedAt, &requesterEmail)
	} else {
		scanErr = row.Scan(&id, &userID, &p.Email, &role, &p.TokenHash, &p.Reason, &requestedBy,
			&status, &adminID, &linkedAt, &p.CreatedAt, &p.ExpiresAt, &decidedAt)
	}
	if err := scanErr; err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, admin.ErrPromotionNotFound
		}
		return nil, fmt.Errorf("scan admin promotion: %w", err)
	}
	var err error
	if p.ID, err = shared.IDFromString(id); err != nil {
		return nil, fmt.Errorf("scan admin promotion id: %w", err)
	}
	if p.UserID, err = shared.IDFromString(userID); err != nil {
		return nil, fmt.Errorf("scan admin promotion user: %w", err)
	}
	p.Role = admin.AdminRole(role)
	p.Status = admin.PromotionStatus(status)
	p.RequestedBy = nullIDFromString(requestedBy)
	p.AdminID = nullIDFromString(adminID)
	if linkedAt.Valid {
		t := linkedAt.Time
		p.LinkedAt = &t
	}
	if decidedAt.Valid {
		t := decidedAt.Time
		p.DecidedAt = &t
	}
	p.RequestedByEmail = requesterEmail
	return &p, nil
}
