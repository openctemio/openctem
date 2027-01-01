package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ mfa.CompanyRepository = (*UserMFARepository)(nil)

// CreateProofCode ends the person's open code of the same kind and stores c.
// The lock on the person's row makes the count and the insert one step, so
// two requests at once cannot both pass the limit.
func (r *UserMFARepository) CreateProofCode(ctx context.Context, c *mfa.ProofCode) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE`, c.UserID.String()); err != nil {
			return fmt.Errorf("lock person: %w", err)
		}
		if c.Kind == mfa.ProofMail {
			var hour, day int
			if err := tx.QueryRowContext(ctx, `
				SELECT COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '1 hour' AND undelivered_at IS NULL), COUNT(*)
				FROM user_proof_codes
				WHERE user_id = $1 AND kind = $2 AND created_at > NOW() - INTERVAL '24 hours'`,
				c.UserID.String(), c.Kind).Scan(&hour, &day); err != nil {
				return fmt.Errorf("count proof codes: %w", err)
			}
			if hour >= mfa.ProofMailPerHour || day >= mfa.ProofMailPerDay {
				return mfa.ErrProofCodeLimit
			}
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_proof_codes SET expires_at = NOW()
			WHERE user_id = $1 AND kind = $2 AND used_at IS NULL AND expires_at > NOW()`,
			c.UserID.String(), c.Kind); err != nil {
			return fmt.Errorf("end older proof code: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_proof_codes (id, user_id, tenant_id, session_id, kind, code_hash, expires_at, issued_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			c.ID.String(), c.UserID.String(), c.TenantID.String(), nullID(&c.SessionID), c.Kind, c.CodeHash,
			c.ExpiresAt, nullID(&c.IssuedBy)); err != nil {
			return fmt.Errorf("create proof code: %w", err)
		}
		return nil
	})
}

// MarkProofCodeUndelivered closes a code of userID, sent for tenantID, that was
// never delivered. The row stays: it counts for the day, not for the hour.
func (r *UserMFARepository) MarkProofCodeUndelivered(ctx context.Context, userID, tenantID, id shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE user_proof_codes SET undelivered_at = NOW(), expires_at = NOW()
		WHERE id = $1 AND user_id = $2 AND tenant_id = $3`,
		id.String(), userID.String(), tenantID.String()); err != nil {
		return fmt.Errorf("close proof code: %w", err)
	}
	return nil
}

// ConsumeProofCode counts the try first, in one statement, so parallel
// guesses cannot exceed the limit.
func (r *UserMFARepository) ConsumeProofCode(ctx context.Context, a mfa.ProofAttempt) (bool, error) {
	var id string
	err := r.db.QueryRowContext(ctx, `
		UPDATE user_proof_codes SET attempts = attempts + 1
		WHERE user_id = $1 AND tenant_id = $2 AND kind = $3
		  AND (session_id IS NULL OR session_id = $4)
		  AND used_at IS NULL AND expires_at > NOW() AND attempts < $5
		RETURNING id`,
		a.UserID.String(), a.TenantID.String(), a.Kind, a.SessionID.String(), mfa.ProofMaxAttempts).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("try proof code: %w", err)
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE user_proof_codes SET used_at = NOW(), session_id = $3
		WHERE id = $1 AND tenant_id = $4 AND code_hash = $2 AND used_at IS NULL`,
		id, a.CodeHash, a.SessionID.String(), a.TenantID.String())
	if err != nil {
		return false, fmt.Errorf("use proof code: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("use proof code: %w", err)
	}
	return n == 1, nil
}

// UsedProofKind returns the kind of the code this session used.
func (r *UserMFARepository) UsedProofKind(ctx context.Context, userID, tenantID, sessionID shared.ID, since time.Time) (string, error) {
	var kind string
	err := r.db.QueryRowContext(ctx, `
		SELECT kind FROM user_proof_codes
		WHERE user_id = $1 AND tenant_id = $2 AND session_id = $3 AND used_at >= $4
		ORDER BY used_at DESC LIMIT 1`,
		userID.String(), tenantID.String(), sessionID.String(), since).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("used proof code: %w", err)
	}
	return kind, nil
}

// ActivateForOrganization is Activate for an authenticator that counts only
// in tenantID. It never replaces an active one.
func (r *UserMFARepository) ActivateForOrganization(ctx context.Context, userID, tenantID shared.ID, pending string, step int64, codeHashes []string) (bool, error) {
	return r.promote(ctx, userID, pending, false, true, step, codeHashes, func(tx *sql.Tx) error {
		if err := clearFactorOrganizations(ctx, tx, userID); err != nil {
			return err
		}
		// A step-up made before the limit stands for the provider the
		// session came from, or (a session with none) for the account only.
		if _, err := tx.ExecContext(ctx, `
			UPDATE sessions SET step_up_tenant_id = COALESCE(idp_tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)
			WHERE user_id = $1 AND step_up_at IS NOT NULL AND step_up_tenant_id IS NULL`,
			userID.String()); err != nil {
			return fmt.Errorf("bind earlier step-ups: %w", err)
		}
		return addFactorOrganization(ctx, tx, userID, tenantID)
	})
}

// AddFactorOrganization makes an authenticator count in tenantID too.
func (r *UserMFARepository) AddFactorOrganization(ctx context.Context, userID, tenantID shared.ID) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := addFactorOrganization(ctx, tx, userID, tenantID); err != nil {
			return err
		}
		return markCredentialsChanged(ctx, tx, userID)
	})
}

func addFactorOrganization(ctx context.Context, tx *sql.Tx, userID, tenantID shared.ID) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_mfa_organizations (user_id, tenant_id) VALUES ($1, $2)
		ON CONFLICT (user_id, tenant_id) DO NOTHING`,
		userID.String(), tenantID.String()); err != nil {
		return fmt.Errorf("add mfa organization: %w", err)
	}
	return nil
}

// ReplaceActiveForOrganizations is ReplaceActive that keeps the limit.
func (r *UserMFARepository) ReplaceActiveForOrganizations(ctx context.Context, userID shared.ID, pending string, step int64, codeHashes []string) (bool, error) {
	return r.promote(ctx, userID, pending, true, true, step, codeHashes, nil)
}

// factorCountsSQL is the condition under which the enabled authenticator row f
// (a user_mfa alias) counts in the organization tenant (a column or parameter):
// one set up through a company's sign-in counts only where it is listed.
func factorCountsSQL(f, tenant string) string {
	return "(NOT " + f + ".organization_only OR EXISTS (SELECT 1 FROM user_mfa_organizations fo WHERE fo.user_id = " +
		f + ".user_id AND fo.tenant_id = " + tenant + "))"
}
