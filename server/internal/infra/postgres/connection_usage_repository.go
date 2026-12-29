package postgres

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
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
// Google, Microsoft and GitHub sign-ins are on, $6 to count as if single sign-on
// were not required.
//
// conn holds the organization's own connections with the issuers whose
// identities each accepts. The two sides err the same way, towards counting
// too many people who may lose access: an identity counts for the connection
// asked about whatever bound it, and as another way in only when an
// organization's sign-on bound it.
const connectionUsageSQL = `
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
), member AS (
	SELECT m.user_id, r.role = 'owner' AS is_owner,
	       EXISTS (SELECT 1 FROM user_identities i JOIN conn c ON i.issuer = ANY (c.issuers)
	                  AND i.scope_tenant_id IS NOT DISTINCT FROM c.scope
	                WHERE i.user_id = m.user_id AND c.id = $2) AS through,
	       EXISTS (SELECT 1 FROM user_identities i JOIN conn c ON i.issuer = ANY (c.issuers)
	                  AND i.scope_tenant_id IS NOT DISTINCT FROM c.scope
	                WHERE i.user_id = m.user_id AND c.id <> $2 AND c.working
	                  AND (c.scope IS NOT NULL OR i.source = 'sso')) AS another,
	       (COALESCE(u.password_hash, '') <> ''
	        OR EXISTS (SELECT 1 FROM user_identities i
	                    WHERE i.user_id = m.user_id AND i.scope_tenant_id IS NULL AND i.source = 'social'
	                      AND (($3 AND i.issuer = 'https://accounts.google.com')
	                        OR ($4 AND i.issuer LIKE 'https://login.microsoftonline.com/%')
	                        OR ($5 AND i.issuer = 'https://github.com')))) AS own,
	       EXISTS (SELECT 1 FROM user_mfa f WHERE f.user_id = m.user_id AND f.enabled) AS two_factor
	  FROM tenant_members m
	  JOIN users u ON u.id = m.user_id AND u.kind = 'person' AND u.status = 'active'
	  JOIN v_user_effective_role r ON r.user_id = m.user_id AND r.tenant_id = m.tenant_id
	 WHERE m.tenant_id = $1 AND m.status = 'active' AND (m.expires_at IS NULL OR m.expires_at > now())
), way AS (
	SELECT is_owner, through,
	       another OR (own AND (NOT o.required OR $6 OR (is_owner AND two_factor))) AS other
	  FROM member, (SELECT COALESCE((settings -> 'security' ->> 'sso_enforced')::boolean, FALSE) AS required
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
		q.SocialGoogle, q.SocialMicrosoft, q.SocialGitHub, q.AsIfNotRequired).
		Scan(&found, &u.Members, &u.CanSignIn, &u.MayLoseAccess, &u.OwnersStillIn, &u.Owners, &u.Required); err != nil {
		return identityprovider.ConnectionUsage{}, fmt.Errorf("count connection usage: %w", err)
	}
	if !found {
		return identityprovider.ConnectionUsage{}, identityprovider.ErrNotFound
	}
	return u, nil
}
