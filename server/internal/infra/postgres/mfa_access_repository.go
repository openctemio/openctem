package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// MFAAccessRepository implements mfa.AccessRepository: the connected
// applications and API keys that do not meet an organization's two-factor
// rule. Every statement is bound to one organization.
type MFAAccessRepository struct{ db *DB }

// NewMFAAccessRepository creates the repository.
func NewMFAAccessRepository(db *DB) *MFAAccessRepository { return &MFAAccessRepository{db: db} }

var _ mfa.AccessRepository = (*MFAAccessRepository)(nil)

// aboveMemberCTE lists the users of organization $1 whose roles, direct or
// through a team, are above the built-in member role
// (permission.IsAboveMember). $3 and $4 are aboveMemberArgs.
const aboveMemberCTE = `above AS (
			SELECT DISTINCT ur.user_id
			  FROM v_user_role_grants ur JOIN roles r ON r.id = ur.role_id
			 WHERE ur.tenant_id = $1
			   AND (r.id = ANY($3::uuid[]) OR r.has_full_data_access OR EXISTS (
			        SELECT 1 FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id AND p.is_active
			         WHERE rp.role_id = r.id AND rp.permission_id = ANY($4)))
		)`

func aboveMemberArgs() (adminRoles, permissions any) {
	return pq.Array([]string{role.OwnerRoleID.String(), role.AdminRoleID.String()}), pq.Array(aiperm.SpellingsAll(permission.AboveMemberPermissions()))
}

// WithoutFactor implements mfa.AccessRepository. One statement for any number
// of members: who is above the member role comes with it.
func (r *MFAAccessRepository) WithoutFactor(ctx context.Context, tenantID shared.ID) (connections, keys []mfa.Access, err error) {
	adminRoles, permissions := aboveMemberArgs()
	rows, err := r.db.QueryContext(ctx, `
		WITH access AS (
			SELECT 'connection' AS kind, g.id, g.user_id, g.second_factor AS proof
			  FROM mcp_oauth_grants g JOIN users u ON u.id = g.user_id
			 WHERE g.tenant_id = $1 AND g.revoked_at IS NULL AND g.expires_at > NOW() AND g.second_factor <> $2
			   AND NOT `+approvedBeforeChange("g")+`
			UNION ALL
			SELECT 'key', k.id, k.user_id, ''
			  FROM api_keys k
			 WHERE k.tenant_id = $1 AND k.user_id IS NOT NULL AND k.status IN ('active', 'suspended')
			   AND (k.expires_at IS NULL OR k.expires_at > NOW())
		), `+aboveMemberCTE+`
		SELECT a.kind, a.id, a.user_id, a.proof, COALESCE(ver.role, ''), u.password_hash IS NOT NULL, COALESCE(u.auth_provider, ''), ab.user_id IS NOT NULL
		  FROM access a
		  JOIN users u ON u.id = a.user_id
		  LEFT JOIN v_user_effective_role ver ON ver.user_id = a.user_id AND ver.tenant_id = $1
		  LEFT JOIN above ab ON ab.user_id = a.user_id
		 WHERE a.proof <> ''
		    OR NOT EXISTS (SELECT 1 FROM user_mfa f WHERE f.user_id = a.user_id AND f.enabled AND `+factorCountsSQL("f", "$1")+`)
		 ORDER BY a.id`, tenantID.String(), mfa.ProofFactor, adminRoles, permissions)
	if err != nil {
		return nil, nil, fmt.Errorf("list access without a second factor: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			a            mfa.Access
			kind, userID string
		)
		if err := rows.Scan(&kind, &a.ID, &userID, &a.Proof, rolekey.Into(&a.Role), &a.HasPassword, &a.Provider, &a.AboveMember); err != nil {
			return nil, nil, fmt.Errorf("scan access without a second factor: %w", err)
		}
		if a.UserID, err = shared.IDFromString(userID); err != nil {
			return nil, nil, fmt.Errorf("access without a second factor: %w", err)
		}
		if kind == "key" {
			keys = append(keys, a)
		} else {
			connections = append(connections, a)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("list access without a second factor: %w", err)
	}
	return connections, keys, nil
}

// End implements mfa.AccessRepository.
func (r *MFAAccessRepository) End(ctx context.Context, tenantID, actorID shared.ID, connectionIDs, keyIDs []string) (connections, keys int, err error) {
	var actor any
	if !actorID.IsZero() {
		actor = actorID.String()
	}
	err = r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if connections, err = execCount(ctx, tx, `
			UPDATE mcp_oauth_grants SET revoked_at = NOW(), revoked_reason = $3
			 WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND revoked_at IS NULL`,
			tenantID.String(), pq.Array(connectionIDs), mcpoauth.RevokedNoSecondFactor); err != nil {
			return fmt.Errorf("end connections without a second factor: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM mcp_oauth_tokens t USING mcp_oauth_grants g
			 WHERE t.grant_id = g.id AND g.tenant_id = $1 AND g.id = ANY($2::uuid[])`,
			tenantID.String(), pq.Array(connectionIDs)); err != nil {
			return fmt.Errorf("delete tokens of ended connections: %w", err)
		}
		if keys, err = execCount(ctx, tx, `
			UPDATE api_keys SET status = 'revoked', revoked_at = NOW(), revoked_by = $3, updated_at = NOW()
			 WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND status IN ('active', 'suspended')`,
			tenantID.String(), pq.Array(keyIDs), actor); err != nil {
			return fmt.Errorf("revoke keys without a second factor: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return connections, keys, nil
}
