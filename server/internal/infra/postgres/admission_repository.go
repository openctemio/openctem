package postgres

import (
	"context"
	"database/sql"

	"github.com/openctemio/openctem/server/pkg/domain/admission"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
)

var _ admission.Store = (*TenantRepository)(nil)

// Admit stores the account, the link and the membership of an admission in one
// transaction. The seat is checked first, as for every membership.
func (r *TenantRepository) Admit(ctx context.Context, a admission.Admission) error {
	if a.Membership != nil {
		if err := r.checkLimit(ctx, a.Membership.TenantID(), limits.Seats, 1); err != nil {
			return err
		}
	}
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if a.NewUser != nil {
			if err := insertUser(ctx, tx, a.NewUser); err != nil {
				return err
			}
		}
		if a.Identity != nil {
			if err := insertUserIdentity(ctx, tx, a.Identity); err != nil {
				return err
			}
		}
		if a.Membership != nil {
			return insertMembership(ctx, tx, a.Membership)
		}
		return nil
	})
}
