package postgres

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ConnectionUsageRepository counts what removing a sign-in connection means
// for an organization (docs/specs/organization-connection-removal.md).
type ConnectionUsageRepository struct {
	db *DB
}

// NewConnectionUsageRepository creates the repository.
func NewConnectionUsageRepository(db *DB) *ConnectionUsageRepository {
	return &ConnectionUsageRepository{db: db}
}

var _ identityprovider.UsageReader = (*ConnectionUsageRepository)(nil)

// connectionUsageSQL: $1 organization, $2 connection, $3 to $5 whether the
// Google, Microsoft and GitHub sign-ins are on, $6 the owner role, $7 to
// count as if single sign-on were not required.
//
// It reads the members with their identities once and groups them, and the
// owners once. Holding the owner role is what v_user_effective_role calls an
// owner. "IS TRUE" on the status keeps the planner off the index on it, and
// its estimate right: without fresh statistics it walked every active user
// through that index for each member, 17 seconds for 10,000 members.
//
// conn holds the organization's own connections with the issuers whose
// identities each accepts. The two sides err the same way, towards counting
// too many people who may lose access: an identity counts for the connection
// asked about whatever bound it, and as another way in only when an
// organization's sign-on bound it.
var connectionUsageSQL = `
WITH conn AS (
	SELECT p.id, NULL::uuid AS scope, ` + workingOIDCSQL + ` AS working,
	       CASE p.provider
	            WHEN 'entra_id' THEN ARRAY['https://login.microsoftonline.com/' || lower(COALESCE(p.tenant_identifier, '')) || '/v2.0']
	            WHEN 'okta' THEN ARRAY[rtrim(COALESCE(p.tenant_identifier, ''), '/') || '/oauth2/default']
	            WHEN 'google_workspace' THEN ARRAY['https://accounts.google.com', 'accounts.google.com']
	            ELSE ARRAY[]::text[] END AS issuers
	  FROM tenant_identity_providers p WHERE p.tenant_id = $1
	UNION ALL
	SELECT s.id, s.tenant_id, ` + workingSAMLSQL + `, ARRAY[s.idp_entity_id]::text[]
	  FROM saml_providers s WHERE s.tenant_id = $1
), accepts AS (
	SELECT c.id, c.scope, c.working, x.issuer FROM conn c CROSS JOIN unnest(c.issuers) AS x(issuer)
), member AS (
	SELECT m.user_id,
	       COALESCE(bool_or(a.id = $2), FALSE) AS through,
	       COALESCE(bool_or(a.id <> $2 AND a.working AND (a.scope IS NOT NULL OR i.source = 'sso')), FALSE) AS another,
	       COALESCE(u.password_hash, '') <> ''
	       OR COALESCE(bool_or(i.scope_tenant_id IS NULL AND i.source = 'social'
	                       AND (($3 AND i.issuer = 'https://accounts.google.com')
	                         OR ($4 AND i.issuer LIKE 'https://login.microsoftonline.com/%')
	                         OR ($5 AND i.issuer = 'https://github.com'))), FALSE) AS own
	  FROM tenant_members m
	  JOIN users u ON u.id = m.user_id AND u.kind = 'person' AND (u.status = 'active') IS TRUE
	  LEFT JOIN user_identities i ON i.user_id = m.user_id
	  LEFT JOIN accepts a ON a.issuer = i.issuer AND a.scope IS NOT DISTINCT FROM i.scope_tenant_id
	 WHERE m.tenant_id = $1 AND m.status = 'active' AND (m.expires_at IS NULL OR m.expires_at > now())
	 GROUP BY m.user_id, u.password_hash
), owner AS MATERIALIZED (
	SELECT r.user_id, COALESCE(f.enabled AND ` + factorCountsSQL("f", "$1") + `, FALSE) AS two_factor
	  FROM user_roles r LEFT JOIN user_mfa f ON f.user_id = r.user_id
	 WHERE r.tenant_id = $1 AND r.role_id = $6
), way AS (
	SELECT w.user_id IS NOT NULL AS is_owner, m.through,
	       m.another OR (m.own AND (NOT o.required OR $7 OR COALESCE(w.two_factor, FALSE))) AS other
	  FROM member m LEFT JOIN owner w ON w.user_id = m.user_id
	 CROSS JOIN (SELECT COALESCE((settings -> 'security' ->> 'sso_enforced')::boolean, FALSE) AS required
	               FROM tenants WHERE id = $1) o
)
SELECT EXISTS (SELECT 1 FROM conn WHERE id = $2), COUNT(*), COUNT(*) FILTER (WHERE through),
       COUNT(*) FILTER (WHERE through AND NOT other), COUNT(*) FILTER (WHERE is_owner AND other), COUNT(*) FILTER (WHERE is_owner),
       COALESCE((SELECT (settings -> 'security' ->> 'sso_enforced')::boolean FROM tenants WHERE id = $1), FALSE)
  FROM way`

// ConnectionUsage implements identityprovider.UsageReader.
func (r *ConnectionUsageRepository) ConnectionUsage(ctx context.Context, q identityprovider.UsageQuery) (identityprovider.ConnectionUsage, error) {
	id, err := shared.IDFromString(q.ConnectionID)
	if err != nil {
		return identityprovider.ConnectionUsage{}, identityprovider.ErrNotFound
	}
	var (
		found bool
		u     identityprovider.ConnectionUsage
	)
	if err := r.db.QueryRowContext(ctx, connectionUsageSQL, q.TenantID.String(), id.String(),
		q.SocialGoogle, q.SocialMicrosoft, q.SocialGitHub, role.OwnerRoleID.String(), q.AsIfNotRequired).
		Scan(&found, &u.Members, &u.CanSignIn, &u.MayLoseAccess, &u.OwnersStillIn, &u.Owners, &u.Required); err != nil {
		return identityprovider.ConnectionUsage{}, fmt.Errorf("count connection usage: %w", err)
	}
	if !found {
		return identityprovider.ConnectionUsage{}, identityprovider.ErrNotFound
	}
	return u, nil
}
