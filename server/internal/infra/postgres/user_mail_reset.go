package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ClaimMailResetLink stores the hash of a reset link about to be sent by
// e-mail, in one conditional UPDATE, and reports whether it did. It does not
// while a link sent after unlessSentAfter is still valid; a zero
// unlessSentAfter always stores. Of requests made at once, one gets true.
func (r *UserRepository) ClaimMailResetLink(ctx context.Context, id shared.ID, tokenHash string, expiresAt, unlessSentAfter time.Time) (bool, error) {
	var limit any
	if !unlessSentAfter.IsZero() {
		limit = unlessSentAfter
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE users
		SET mail_reset_token = $2, mail_reset_expires_at = $3, mail_reset_sent_at = NOW()
		WHERE id = $1
		  AND ($4::timestamptz IS NULL OR mail_reset_sent_at IS NULL OR mail_reset_sent_at <= $4
		       OR mail_reset_expires_at <= NOW())
	`, id.String(), tokenHash, expiresAt, limit)
	if err != nil {
		return false, fmt.Errorf("store mailed reset link: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("rows affected: %w", err)
	}
	return n == 1, nil
}
