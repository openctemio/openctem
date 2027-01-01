package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// The platform administrator may create only the first owner of an
// organization that has none (owner decision 2026-10-02, RFC-022). These two
// methods back that rule; the check and the insert share one transaction and a
// per-organization advisory lock, so two concurrent requests cannot both see
// "no owner" and create two owners.
//
// Any owner membership counts, active or suspended: an organization whose
// owner is suspended (or whose owner's account is blocked or erased) has an
// owner, and its data is theirs. Only the explicit owner recovery (super
// admin, recovery=true) may add an owner then, and only while none of its
// owners is usable (UsableOwnerExists).

// ownerPresenceQuery reports whether the organization has any member who is
// its owner (by membership label or by holding the system owner role), and
// whether any of them is usable (UsableOwnerExists: active membership and an
// account that is active and not erased), and when the platform last blocked
// one of them, within the last $2 seconds.
var ownerPresenceQuery = `
	SELECT EXISTS (
	        SELECT 1 FROM tenant_members m
	         WHERE m.tenant_id = $1
	           AND EXISTS (
	                SELECT 1 FROM v_user_effective_role ver
	                 WHERE ver.tenant_id = m.tenant_id AND ver.user_id = m.user_id
	                   AND ver.role = 'owner')),
	       ` + UsableOwnerExists("$1") + `,
	       (SELECT max(u.blocked_at) FROM tenant_members m
	          JOIN users u ON u.id = m.user_id
	          JOIN v_user_effective_role ver ON ver.tenant_id = m.tenant_id AND ver.user_id = m.user_id
	         WHERE m.tenant_id = $1 AND ver.role = 'owner'
	           AND COALESCE(m.status, 'active') = 'active'
	           AND u.blocked_at > now() - make_interval(secs => $2)
	           AND ` + accountUsedSQL + `)`

// accountUsedSQL says that somebody has used the account u: it has or had a
// password, or signed in. An account created for a person who never came has
// not, so blocking it takes nothing from anybody.
const accountUsedSQL = `(u.password_hash IS NOT NULL OR u.last_login_at IS NOT NULL OR u.erased_at IS NOT NULL)`

type ownerQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func queryOwnerPresence(ctx context.Context, q ownerQuerier, tenantID string) (tenant.OwnerPresence, error) {
	var p tenant.OwnerPresence
	if err := q.QueryRowContext(ctx, ownerPresenceQuery, tenantID, tenant.OwnerRecoveryAfterBlock.Seconds()).Scan(&p.Any, &p.Active, &p.BlockedAt); err != nil {
		return p, fmt.Errorf("check organization owner: %w", err)
	}
	return p, nil
}

// OwnerPresence reports whether the organization has an owner, and whether
// any of its owners is active.
func (r *TenantRepository) OwnerPresence(ctx context.Context, tenantID shared.ID) (tenant.OwnerPresence, error) {
	return queryOwnerPresence(ctx, r.db, tenantID.String())
}

// CreateFirstOwnerMembership inserts m, which must be an owner membership, and
// the matching system owner role, only when the organization has no owner at
// all, or, with recovery, no active owner. It returns
// tenant.ErrOrganizationHasOwner otherwise.
func (r *TenantRepository) CreateFirstOwnerMembership(ctx context.Context, m *tenant.Membership, recovery bool) error {
	return r.createOwnerMembership(ctx, m, recovery, nil)
}

// CreateApprovedOwnerMembership is CreateFirstOwnerMembership for a recovery a
// second platform owner approved: a recent block of an owner does not refuse it
// when approval, asked under the same lock, holds for this new owner's address
// and this block. The approval stays held until the insert is committed or
// rolled back. The app role may not read the console's approvals, so approval
// runs on the console pool (AdminApprovalRepository.HoldOwnerRecovery).
func (r *TenantRepository) CreateApprovedOwnerMembership(ctx context.Context, m *tenant.Membership, approval tenant.OwnerRecoveryApproval) error {
	return r.createOwnerMembership(ctx, m, true, approval)
}

// holdOwnerRecovery asks approval about the new owner of m. It returns
// tenant.ErrOwnerBlockedRecently when there is none, or it does not count.
func holdOwnerRecovery(ctx context.Context, tx *sql.Tx, m *tenant.Membership, blockedAt time.Time, approval tenant.OwnerRecoveryApproval) (release func(), err error) {
	if approval == nil {
		return nil, tenant.ErrOwnerBlockedRecently
	}
	var email string
	if err := tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, m.UserID().String()).Scan(&email); err != nil {
		return nil, fmt.Errorf("read new owner: %w", err)
	}
	ok, release, err := approval(ctx, email, blockedAt)
	if err != nil {
		return nil, fmt.Errorf("check owner recovery approval: %w", err)
	}
	if !ok {
		return nil, tenant.ErrOwnerBlockedRecently
	}
	return release, nil
}

func (r *TenantRepository) createOwnerMembership(ctx context.Context, m *tenant.Membership, recovery bool, approval tenant.OwnerRecoveryApproval) (err error) {
	if !m.IsOwner() {
		return fmt.Errorf("%w: first-owner membership must have the owner role", shared.ErrValidation)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin tx: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	tenantID := m.TenantID().String()
	if _, err = tx.ExecContext(ctx,
		`SELECT pg_advisory_xact_lock(hashtext('tenant_first_owner'), hashtext($1))`, tenantID); err != nil {
		return fmt.Errorf("lock organization: %w", err)
	}
	presence, err := queryOwnerPresence(ctx, tx, tenantID)
	if err != nil {
		return err
	}
	refusal := presence.Refusal(recovery)
	if errors.Is(refusal, tenant.ErrOwnerBlockedRecently) {
		var release func()
		if release, refusal = holdOwnerRecovery(ctx, tx, m, *presence.BlockedAt, approval); release != nil {
			defer release() // after the commit, or before the rollback
		}
	}
	if refusal != nil {
		err = refusal
		return err
	}

	err = insertOwnerMembershipTx(ctx, tx, m)
	if err != nil {
		return err
	}
	// A new first owner ends any ownership invitation still waiting
	// (docs/architecture/organization-ownership-invitations.md).
	if _, err = tx.ExecContext(ctx, `
		UPDATE organization_owner_invitations
		   SET status = 'canceled', responded_at = $2, updated_at = $2
		 WHERE tenant_id = $1 AND status = 'pending'`, tenantID, m.JoinedAt()); err != nil {
		return fmt.Errorf("cancel ownership invitation: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit first owner: %w", err)
	}
	return nil
}

// AnotherMemberUsedAccount reports whether anybody but userID ever used their
// account as a member of the organization, whatever their membership is now.
func (r *TenantRepository) AnotherMemberUsedAccount(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	var used bool
	if err := r.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM tenant_members m JOIN users u ON u.id = m.user_id
		 WHERE m.tenant_id = $1 AND m.user_id <> $2 AND `+accountUsedSQL+`)`,
		tenantID.String(), userID.String()).Scan(&used); err != nil {
		return false, fmt.Errorf("check organization members: %w", err)
	}
	return used, nil
}

// activeOwnersQuery lists the organization's active owners (same definition as
// activeOwnerExistsQuery) whose user account is active.
var activeOwnersQuery = `
	SELECT u.id, u.email, u.name,
	       COALESCE(u.password_hash, '') <> '' AND (
	           NOT COALESCE((SELECT (t.settings -> 'security' ->> 'sso_enforced')::boolean FROM tenants t WHERE t.id = m.tenant_id), FALSE)
	           OR EXISTS (SELECT 1 FROM user_mfa f WHERE f.user_id = u.id AND f.enabled AND ` + factorCountsSQL("f", "m.tenant_id") + `))
	  FROM tenant_members m
	  JOIN users u ON u.id = m.user_id
	 WHERE m.tenant_id = $1
	   AND COALESCE(m.status, 'active') = 'active'
	   AND u.status = 'active'
	   AND EXISTS (
	        SELECT 1 FROM v_user_effective_role ver
	         WHERE ver.tenant_id = m.tenant_id AND ver.user_id = m.user_id
	           AND ver.role = 'owner')`

// ListActiveOwners returns the organization's active owners, for notifying
// them of an SSO change that waits for their approval.
func (r *TenantRepository) ListActiveOwners(ctx context.Context, tenantID shared.ID) ([]ssochange.OwnerContact, error) {
	rows, err := r.db.QueryContext(ctx, activeOwnersQuery+` ORDER BY u.email`, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("list organization owners: %w", err)
	}
	defer rows.Close()
	var out []ssochange.OwnerContact
	for rows.Next() {
		var idStr string
		var c ssochange.OwnerContact
		if err := rows.Scan(&idStr, &c.Email, &c.Name, &c.CanUsePassword); err != nil {
			return nil, fmt.Errorf("scan organization owner: %w", err)
		}
		id, err := shared.IDFromString(idStr)
		if err != nil {
			return nil, fmt.Errorf("parse owner id: %w", err)
		}
		c.UserID = id
		out = append(out, c)
	}
	return out, rows.Err()
}

// IsActiveOwner reports whether userID is an active owner of the organization,
// read from the database rather than from the caller's token.
func (r *TenantRepository) IsActiveOwner(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	var exists bool
	q := `SELECT EXISTS (` + activeOwnersQuery + ` AND m.user_id = $2)`
	if err := r.db.QueryRowContext(ctx, q, tenantID.String(), userID.String()).Scan(&exists); err != nil {
		return false, fmt.Errorf("check organization owner: %w", err)
	}
	return exists, nil
}
