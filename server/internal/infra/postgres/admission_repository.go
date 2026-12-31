package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/admission"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ admission.Store = (*TenantRepository)(nil)

// Admit stores the account, the link and the membership of an admission in one
// transaction. The seat is checked first, as for every membership, and once
// more in the transaction: people who arrive together do not share the last
// seat.
func (r *TenantRepository) Admit(ctx context.Context, a admission.Admission) error {
	seats := limits.Unlimited
	if a.Membership != nil {
		org := a.Membership.TenantID()
		if err := r.checkLimit(ctx, org, limits.Seats, 1); err != nil {
			return err
		}
		var err error
		if seats, err = r.limitOr(ctx, org, limits.Seats, limits.Unlimited); err != nil {
			return err
		}
	}
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if seats != limits.Unlimited {
			if err := r.takeSeat(ctx, tx, a.Membership.TenantID(), seats); err != nil {
				return err
			}
		}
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

// takeSeat refuses when no seat is left. Admissions to the organization wait
// for each other until the transaction ends, so the count includes the ones
// before this one.
func (r *TenantRepository) takeSeat(ctx context.Context, tx *sql.Tx, tenantID shared.ID, seats int) error {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('admission-seat:' || $1::text, 0))`, tenantID.String()); err != nil {
		return fmt.Errorf("wait for other admissions: %w", err)
	}
	var used int
	if err := tx.QueryRowContext(ctx, seatsUsedSQL, tenantID.String()).Scan(&used); err != nil {
		return fmt.Errorf("count seats: %w", err)
	}
	if !limits.AllowAddition(seats, used, 1) {
		r.recordRefusals(limits.Seats, 1)
		return &limits.ErrLimitReached{Key: limits.Seats, Limit: seats, Used: used}
	}
	return nil
}
