package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ mfa.PeopleRepository = (*MFAAccessRepository)(nil)

// People implements mfa.PeopleRepository. Old sessions are deleted, so an
// account that has none left is placed by the organization its SAML identity
// belongs to.
func (r *MFAAccessRepository) People(ctx context.Context, tenantID shared.ID) ([]mfa.Person, error) {
	adminRoles, permissions := aboveMemberArgs()
	rows, err := r.db.QueryContext(ctx, `
		WITH `+aboveMemberCTE+`
		SELECT m.user_id, COALESCE(ver.role, 'member'), ab.user_id IS NOT NULL,
		       u.password_hash IS NOT NULL, u.auth_provider,
		       EXISTS (SELECT 1 FROM user_mfa f WHERE f.user_id = m.user_id AND f.enabled AND `+factorCountsSQL("f", "$1")+`),
		       COALESCE(last.idp_tenant_id, saml.scope_tenant_id), COALESCE(last.mfa_evidence, false),
		       CASE WHEN m.kind = 'external' THEN m.home_tenant_id END, COALESCE(m.home_domain, '')
		  FROM tenant_members m
		  JOIN users u ON u.id = m.user_id
		  LEFT JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		  LEFT JOIN above ab ON ab.user_id = m.user_id
		  LEFT JOIN LATERAL (
		       SELECT s.idp_tenant_id, s.mfa_evidence
		         FROM sessions s
		        WHERE s.user_id = m.user_id AND s.auth_method IN ('sso', 'saml')
		        ORDER BY s.created_at DESC LIMIT 1) last ON true
		  LEFT JOIN LATERAL (
		       SELECT i.scope_tenant_id
		         FROM user_identities i
		        WHERE i.user_id = m.user_id AND i.scope_tenant_id IS NOT NULL
		        ORDER BY i.scope_tenant_id = m.tenant_id DESC, i.last_used_at DESC NULLS LAST LIMIT 1) saml ON u.password_hash IS NULL
		 WHERE m.tenant_id = $1 AND m.status = 'active' AND (m.expires_at IS NULL OR m.expires_at > NOW())
		   AND u.kind = $2 AND u.status = 'active' AND u.erased_at IS NULL
		 ORDER BY m.user_id`, tenantID.String(), "person", adminRoles, permissions)
	if err != nil {
		return nil, fmt.Errorf("list people for the two-factor rule: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var people []mfa.Person
	for rows.Next() {
		var (
			p         mfa.Person
			userID    string
			idp, home sql.NullString
		)
		if err := rows.Scan(&userID, &p.Role, &p.AboveMember, &p.HasPassword, &p.Provider, &p.Enrolled,
			&idp, &p.Evidence, &home, &p.HomeDomain); err != nil {
			return nil, fmt.Errorf("scan a person for the two-factor rule: %w", err)
		}
		if p.UserID, err = shared.IDFromString(userID); err != nil {
			return nil, fmt.Errorf("person for the two-factor rule: %w", err)
		}
		if p.SignedInAt, err = nullTenantID(idp); err != nil {
			return nil, err
		}
		if p.HomeTenantID, err = nullTenantID(home); err != nil {
			return nil, err
		}
		people = append(people, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list people for the two-factor rule: %w", err)
	}
	return people, nil
}

func nullTenantID(v sql.NullString) (shared.ID, error) {
	if !v.Valid {
		return shared.ID{}, nil
	}
	id, err := shared.IDFromString(v.String)
	if err != nil {
		return shared.ID{}, fmt.Errorf("organization of a sign-in: %w", err)
	}
	return id, nil
}
