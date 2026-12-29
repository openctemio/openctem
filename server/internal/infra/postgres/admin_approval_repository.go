package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AdminApprovalRepository stores four-eyes approvals (admin_approvals). Every
// state change is one conditional UPDATE, so two concurrent decisions or uses
// can never both apply.
type AdminApprovalRepository struct {
	db *DB
}

// NewAdminApprovalRepository creates the repository.
func NewAdminApprovalRepository(db *DB) *AdminApprovalRepository {
	return &AdminApprovalRepository{db: db}
}

var _ admin.ApprovalRepository = (*AdminApprovalRepository)(nil)

const adminApprovalColumns = `a.id, a.action, a.target, a.target_label, a.reason, a.requested_by, a.requested_at,
	a.expires_at, a.decided_by, a.decided_at, COALESCE(a.decision, ''), a.decision_note, a.consumed_at`

// Create inserts a new request.
func (r *AdminApprovalRepository) Create(ctx context.Context, a *admin.Approval) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO admin_approvals (id, action, target, target_label, reason, requested_by, requested_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		a.ID.String(), string(a.Action), a.Target, a.TargetLabel, a.Reason, a.RequestedBy.String(),
		a.RequestedAt, a.ExpiresAt)
	if err != nil {
		return fmt.Errorf("create approval: %w", err)
	}
	return nil
}

// Get returns one approval.
func (r *AdminApprovalRepository) Get(ctx context.Context, id shared.ID) (*admin.Approval, error) {
	row := r.db.QueryRowContext(ctx, `SELECT `+adminApprovalColumns+` FROM admin_approvals a WHERE a.id = $1`, id.String())
	return scanApproval(row)
}

// List returns open requests and those made after since, newest first.
func (r *AdminApprovalRepository) List(ctx context.Context, since time.Time, limit int) ([]*admin.Approval, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT `+adminApprovalColumns+`, COALESCE(req.email, ''), COALESCE(dec.email, '')
		FROM admin_approvals a
		LEFT JOIN admin_users req ON req.id = a.requested_by
		LEFT JOIN admin_users dec ON dec.id = a.decided_by
		WHERE a.requested_at >= $1 OR (a.decision IS NULL AND a.expires_at > NOW())
		ORDER BY a.requested_at DESC
		LIMIT $2`, since, limit)
	if err != nil {
		return nil, fmt.Errorf("list approvals: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]*admin.Approval, 0)
	for rows.Next() {
		a, err := scanApprovalFields(rows, true)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// FindPending returns the requester's open request for action and target.
func (r *AdminApprovalRepository) FindPending(ctx context.Context, requestedBy shared.ID, action admin.ApprovalAction, target string, now time.Time) (*admin.Approval, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT `+adminApprovalColumns+` FROM admin_approvals a
		WHERE a.requested_by = $1 AND a.action = $2 AND a.target = $3
		  AND a.decision IS NULL AND a.expires_at > $4
		ORDER BY a.requested_at DESC LIMIT 1`,
		requestedBy.String(), string(action), target, now)
	return scanApproval(row)
}

// Decide records a decision on a pending, unexpired request.
func (r *AdminApprovalRepository) Decide(ctx context.Context, id, decidedBy shared.ID, decision, note string, now time.Time) (*admin.Approval, error) {
	if decision != admin.DecisionCanceled {
		// Checked before the update so the caller gets the precise error;
		// the table constraint refuses it as well.
		cur, err := r.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		if cur.RequestedBy == decidedBy {
			return nil, admin.ErrSelfApproval
		}
	}
	row := r.db.QueryRowContext(ctx, `
		UPDATE admin_approvals a
		SET decision = $3, decided_by = $2, decided_at = $4, decision_note = $5
		WHERE a.id = $1 AND a.decision IS NULL AND a.expires_at > $4
		RETURNING `+adminApprovalColumns,
		id.String(), decidedBy.String(), decision, now, note)
	a, err := scanApproval(row)
	if errors.Is(err, admin.ErrApprovalNotFound) {
		if _, gerr := r.Get(ctx, id); gerr != nil {
			return nil, gerr
		}
		return nil, admin.ErrApprovalNotPending
	}
	return a, err
}

// Consume spends the requester's oldest usable approval for action and target.
// An approval lapses, in the same statement that would spend it, when the
// person who asked is no longer an active platform owner or the person who
// approved is no longer an active platform owner other than an emergency
// account: it stays unspent and the caller gets ErrApprovalNotFound.
func (r *AdminApprovalRepository) Consume(ctx context.Context, requestedBy shared.ID, action admin.ApprovalAction, target string, now time.Time) (*admin.Approval, error) {
	row := r.db.QueryRowContext(ctx, `
		UPDATE admin_approvals a SET consumed_at = $4
		WHERE a.id = (
			SELECT ap.id FROM admin_approvals ap
			WHERE ap.requested_by = $1 AND ap.action = $2 AND ap.target = $3
			  AND ap.decision = 'approved' AND ap.consumed_at IS NULL AND ap.expires_at > $4
			  AND EXISTS (SELECT 1 FROM admin_users req
			              WHERE req.id = ap.requested_by AND req.is_active AND req.role = 'super_admin')
			  AND EXISTS (SELECT 1 FROM admin_users dec
			              WHERE dec.id = ap.decided_by AND dec.is_active AND dec.role = 'super_admin'
			                AND NOT dec.is_break_glass)
			ORDER BY ap.decided_at
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		) AND a.consumed_at IS NULL
		RETURNING `+adminApprovalColumns,
		requestedBy.String(), string(action), target, now)
	return scanApproval(row)
}

// platformOwnerSinceBefore says that administrator a is a platform owner who may
// approve, and was one before the moment at (a parameter): the account is older,
// and it was not made, reactivated or unmarked as an emergency account since.
// Every such change asks the approval gate first, which writes the audit row
// read here.
func platformOwnerSinceBefore(a, at string) string {
	return `(` + a + `.is_active AND ` + a + `.role = 'super_admin' AND NOT ` + a + `.is_break_glass
		AND ` + a + `.created_at < ` + at + `
		AND NOT EXISTS (
			SELECT 1 FROM admin_audit_logs l
			 WHERE l.created_at >= ` + at + `
			   AND l.action IN ('approval.used', 'approval.single_admin')
			   AND l.request_body->>'action' = 'admin.grant_super_admin'
			   AND l.request_body->>'target' = 'admin:' || ` + a + `.id::text))`
}

// PlatformOwnerSinceBefore reports whether the administrator may approve and was
// a platform owner before at.
func (r *AdminApprovalRepository) PlatformOwnerSinceBefore(ctx context.Context, adminID shared.ID, at time.Time) (bool, error) {
	var ok bool
	if err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM admin_users a WHERE a.id = $1 AND `+
		platformOwnerSinceBefore("a", "$2::timestamptz")+`)`, adminID.String(), at).Scan(&ok); err != nil {
		return false, fmt.Errorf("check approver: %w", err)
	}
	return ok, nil
}

// HoldOwnerRecovery reports whether approval id is a spent approval of exactly
// this owner recovery, given by somebody else who was a platform owner before
// the block, and keeps it so: the approval and its approver are locked until
// release is called. The caller inserts the new owner in between, on the app
// pool, whose role may not read this table.
func (r *AdminApprovalRepository) HoldOwnerRecovery(ctx context.Context, id, tenantID shared.ID, email string, blockedAt time.Time) (ok bool, release func(), err error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, nil, fmt.Errorf("hold approval: %w", err)
	}
	end := func() { _ = tx.Rollback() } // nothing is written: it only ends the locks
	var one int
	err = tx.QueryRowContext(ctx, `
		SELECT 1 FROM admin_approvals ap
		  JOIN admin_users dec ON dec.id = ap.decided_by
		 WHERE ap.id = $1 AND ap.action = $2 AND ap.target = $3
		   AND ap.decision = 'approved' AND ap.consumed_at IS NOT NULL AND ap.expires_at > now()
		   AND ap.decided_by <> ap.requested_by
		   AND `+platformOwnerSinceBefore("dec", "$4::timestamptz")+`
		   FOR SHARE OF ap, dec`,
		id.String(), string(admin.ApprovalOwnerRecovery), admin.OwnerRecoveryTarget(tenantID, email, blockedAt), blockedAt).Scan(&one)
	if err != nil {
		end()
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("hold approval: %w", err)
	}
	return true, end, nil
}

// Release makes a consumed approval usable again.
func (r *AdminApprovalRepository) Release(ctx context.Context, id shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE admin_approvals SET consumed_at = NULL WHERE id = $1`, id.String()); err != nil {
		return fmt.Errorf("release approval: %w", err)
	}
	return nil
}

func scanApproval(row *sql.Row) (*admin.Approval, error) {
	a, err := scanApprovalFields(row, false)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, admin.ErrApprovalNotFound
	}
	return a, err
}

func scanApprovalFields(s rowScanner, withEmails bool) (*admin.Approval, error) {
	var (
		a                   admin.Approval
		id, by              string
		action              string
		decidedBy           sql.NullString
		decidedAt, consumed sql.NullTime
	)
	dest := []any{&id, &action, &a.Target, &a.TargetLabel, &a.Reason, &by, &a.RequestedAt,
		&a.ExpiresAt, &decidedBy, &decidedAt, &a.Decision, &a.Note, &consumed}
	if withEmails {
		dest = append(dest, &a.RequestedByEmail, &a.DecidedByEmail)
	}
	if err := scanNullAsZero(s, dest...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, fmt.Errorf("scan approval: %w", err)
	}
	var err error
	if a.ID, err = shared.IDFromString(id); err != nil {
		return nil, err
	}
	if a.RequestedBy, err = shared.IDFromString(by); err != nil {
		return nil, err
	}
	a.Action = admin.ApprovalAction(action)
	if decidedBy.Valid {
		did, err := shared.IDFromString(decidedBy.String)
		if err != nil {
			return nil, err
		}
		a.DecidedBy = &did
	}
	if decidedAt.Valid {
		t := decidedAt.Time
		a.DecidedAt = &t
	}
	if consumed.Valid {
		t := consumed.Time
		a.ConsumedAt = &t
	}
	return &a, nil
}

// Waiting counts the four-eyes requests that wait for a decision
// by administrator adminID, and the age of the oldest in seconds. A person
// never decides on their own request, so theirs are left out.
func (r *AdminApprovalRepository) Waiting(ctx context.Context, adminID string, now time.Time) (waiting int64, oldestSeconds float64, err error) {
	if err := r.db.QueryRowContext(ctx, `
		SELECT count(*), COALESCE(EXTRACT(EPOCH FROM $2::timestamptz - min(requested_at)), 0)
		FROM admin_approvals
		WHERE decision IS NULL AND expires_at > $2 AND requested_by <> $1`, adminID, now,
	).Scan(&waiting, &oldestSeconds); err != nil {
		return 0, 0, fmt.Errorf("approvals waiting: %w", err)
	}
	return waiting, oldestSeconds, nil
}
