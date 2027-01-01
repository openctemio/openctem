package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/securityoverview"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SecurityOverviewRepository counts the rows behind the security overview
// (docs/architecture/security-overview.md). Every count carries the tenant.
type SecurityOverviewRepository struct {
	db *DB
}

// NewSecurityOverviewRepository creates the repository.
func NewSecurityOverviewRepository(db *DB) *SecurityOverviewRepository {
	return &SecurityOverviewRepository{db: db}
}

var _ securityoverview.Counter = (*SecurityOverviewRepository)(nil)

// securityOverviewCountsSQL: $1 tenant, $2 now, $3 key expiry window, $4 unused
// window, $5 never-used grace (all intervals in seconds).
var securityOverviewCountsSQL = `
SELECT
	(SELECT count(*) FROM tenant_members m
		JOIN users u ON u.id = m.user_id
		LEFT JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		WHERE m.tenant_id = $1 AND COALESCE(m.status, 'active') = 'active' AND u.kind = 'person'
		  AND COALESCE(ver.role, 'member') IN ('owner', 'admin')
		  AND u.auth_provider = 'local'
		  AND NOT EXISTS (SELECT 1 FROM user_mfa f WHERE f.user_id = m.user_id AND f.enabled AND ` + factorCountsSQL("f", "$1") + `)),
	(SELECT count(*) FROM tenant_members m
		JOIN users u ON u.id = m.user_id
		WHERE m.tenant_id = $1 AND COALESCE(m.status, 'active') = 'active' AND u.kind = 'person'
		  AND ((u.last_login_at IS NOT NULL AND u.last_login_at < $2::timestamptz - make_interval(secs => $4))
		    OR (u.last_login_at IS NULL AND m.joined_at < $2::timestamptz - make_interval(secs => $5)))),
	(SELECT count(*) FROM organization_join_requests j
		WHERE j.tenant_id = $1 AND j.status = 'pending' AND j.expires_at > $2),
	(SELECT count(*) FROM api_keys k
		WHERE k.tenant_id = $1 AND k.status = 'active'
		  AND k.expires_at IS NOT NULL AND k.expires_at <= $2::timestamptz + make_interval(secs => $3)),
	(SELECT count(*) FROM api_keys k
		WHERE k.tenant_id = $1 AND k.status = 'active'
		  AND (k.expires_at IS NULL OR k.expires_at > $2)
		  AND ((k.last_used_at IS NULL AND k.created_at < $2::timestamptz - make_interval(secs => $5))
		    OR k.last_used_at < $2::timestamptz - make_interval(secs => $4))),
	(SELECT count(*) FROM scim_tokens t WHERE t.tenant_id = $1 AND t.status = 'active'),
	(SELECT count(*) FROM scim_tokens t
		WHERE t.tenant_id = $1 AND t.status = 'active'
		  AND ((t.last_used_at IS NULL AND t.created_at < $2::timestamptz - make_interval(secs => $5))
		    OR t.last_used_at < $2::timestamptz - make_interval(secs => $4))),
	(SELECT count(*) FROM verified_domains d
		WHERE d.tenant_id = $1 AND d.purpose = 'sso' AND d.status = 'verified'),
	(SELECT count(*) FROM support_grants g
		WHERE g.tenant_id = $1 AND g.revoked_at IS NULL AND g.starts_at <= $2 AND g.expires_at > $2)`

// Counts returns the organization's counts as of now.
func (r *SecurityOverviewRepository) Counts(ctx context.Context, tenantID shared.ID, now time.Time) (securityoverview.Counts, error) {
	var c securityoverview.Counts
	if tenantID.IsZero() {
		return c, fmt.Errorf("%w: tenant required", shared.ErrValidation)
	}
	err := r.db.QueryRowContext(ctx, securityOverviewCountsSQL,
		tenantID.String(), now,
		int64(securityoverview.APIKeyExpiryWindow/time.Second),
		int64(securityoverview.UnusedAfter/time.Second),
		int64(securityoverview.NeverUsedGrace/time.Second),
	).Scan(&c.AdminsWithoutMFA, &c.DormantMembers, &c.PendingJoinRequests,
		&c.APIKeysExpiring, &c.APIKeysUnused, &c.SCIMTokensActive, &c.SCIMTokensUnused,
		&c.VerifiedDomains, &c.ActiveSupportGrants)
	if err != nil {
		return c, fmt.Errorf("security overview counts: %w", err)
	}
	return c, nil
}

// LastChanges returns, for each listed audit action, the last audited change
// of the tenant (who, when). Tenant-scoped; one row per action.
func (r *SecurityOverviewRepository) LastChanges(ctx context.Context, tenantID shared.ID, actions []string) (map[string]securityoverview.LastChange, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT ON (action) action, CASE WHEN `+actorIsAdminSQL+` THEN 'platform-admin' ELSE COALESCE(actor_email, '') END, logged_at
		FROM audit_logs
		WHERE tenant_id = $1 AND action = ANY($2) AND result = 'success'
		ORDER BY action, logged_at DESC`, tenantID.String(), pq.Array(actions))
	if err != nil {
		return nil, fmt.Errorf("read setting changes: %w", err)
	}
	defer rows.Close()
	out := make(map[string]securityoverview.LastChange, len(actions))
	for rows.Next() {
		var action string
		var c securityoverview.LastChange
		if err := rows.Scan(&action, &c.Actor, &c.At); err != nil {
			return nil, fmt.Errorf("scan setting change: %w", err)
		}
		c.Actor = audit.ReadableActor(c.Actor)
		out[action] = c
	}
	return out, rows.Err()
}

// ResultPolicyMode returns whether the tenant stored a policy for sensor
// results without a command, and its mode ("" stored false: the defaults).
func (r *SecurityOverviewRepository) ResultPolicyMode(ctx context.Context, tenantID shared.ID) (bool, string, error) {
	var mode string
	err := r.db.QueryRowContext(ctx, `SELECT mode FROM sensor_result_policies WHERE tenant_id = $1`, tenantID.String()).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "quarantine", nil
	}
	if err != nil {
		return false, "", fmt.Errorf("read result policy: %w", err)
	}
	return true, mode, nil
}
