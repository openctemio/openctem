package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
)

// When a connection counts as working: the sign-in page would offer it
// (SSOService.GetProvidersForTenant, SAMLService.ActiveSAMLConnection).
// p is tenant_identity_providers, s is saml_providers.
const (
	workingOIDCSQL = `(COALESCE(p.is_active, false) AND (p.provider <> 'entra_id' OR COALESCE(p.tenant_identifier, '')
		~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'))`
	workingSAMLSQL = `(s.enabled AND s.idp_entity_id <> '' AND s.idp_sso_url <> '' AND s.idp_certificate <> '')`
)

// workingConnections counts the organization's working sign-in connections.
func workingConnections(ctx context.Context, tx *sql.Tx, tenantID string) (int, error) {
	var n int
	if err := tx.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM tenant_identity_providers p WHERE p.tenant_id = $1 AND `+workingOIDCSQL+`)
		     + (SELECT COUNT(*) FROM saml_providers s WHERE s.tenant_id = $1 AND `+workingSAMLSQL+`)`,
		tenantID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count sign-in connections: %w", err)
	}
	return n, nil
}

// keepLastConnection runs write in tx and refuses it with ErrLastConnection
// when it takes the last working connection from an organization that requires
// single sign-on. Every write that can stop a connection from working goes
// through here.
//
// The organization's row is locked first, so two removals, or a removal and
// turning the requirement on (UpdateSettingsSection), happen one after the
// other. NO KEY UPDATE does not hold up rows that merely refer to the
// organization. A write that saves a connection is wrapped in unlessLocked.
func keepLastConnection(ctx context.Context, tx *sql.Tx, tenantID string, write func() error) error {
	var required bool
	err := tx.QueryRowContext(ctx, `
		SELECT COALESCE((settings -> 'security' ->> 'sso_enforced')::boolean, FALSE)
		  FROM tenants WHERE id = $1 FOR NO KEY UPDATE`, tenantID).Scan(&required)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("lock organization for its sign-in connections: %w", err)
	}
	if !required {
		return write()
	}
	before, err := workingConnections(ctx, tx, tenantID)
	if err != nil {
		return err
	}
	if err := write(); err != nil {
		return err
	}
	after, err := workingConnections(ctx, tx, tenantID)
	if err != nil {
		return err
	}
	// With none before, the write takes nothing away: tidying up stays possible.
	if before > 0 && after == 0 {
		return identityprovider.ErrLastConnection
	}
	return nil
}
