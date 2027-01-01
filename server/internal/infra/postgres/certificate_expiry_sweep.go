package postgres

// Reads of the daily step over stored certificate expiries
// (certmonitor.ExpirySweep). Every read of one organization's data carries
// its id.

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ExpiringCertificateTenants lists the organizations with an open
// certificate_expiring exposure. Out-of-scope assets are left out: nothing is
// raised or announced about an asset that is not the organization's.
func (r *ExposureRepository) ExpiringCertificateTenants(ctx context.Context) ([]shared.ID, error) {
	return r.expiryIDs(ctx, `SELECT DISTINCT tenant_id FROM exposure_events
		WHERE NOT asset_out_of_scope AND event_type = 'certificate_expiring' AND state IN `+exposure.OpenStatesSQL)
}

// ExpiringCertificates lists one organization's open certificate_expiring
// exposures after the id, in id order.
func (r *ExposureRepository) ExpiringCertificates(ctx context.Context, tenantID, after shared.ID, limit int) ([]shared.ID, error) {
	return r.expiryIDs(ctx, `SELECT id FROM exposure_events
		WHERE tenant_id = $1 AND NOT asset_out_of_scope AND event_type = 'certificate_expiring' AND state IN `+exposure.OpenStatesSQL+`
		  AND id > $2 ORDER BY id LIMIT $3`, tenantID.String(), after.String(), limit)
}

// ServedCertificateNotAfters returns the end dates of the certificate assets
// the asset serves.
func (r *ExposureRepository) ServedCertificateNotAfters(ctx context.Context, tenantID, assetID shared.ID) ([]string, error) {
	return r.expiryStrings(ctx, `
		SELECT coalesce(c.properties->'certificate'->>'not_after', c.properties->>'not_after')
		FROM asset_relationships rel
		JOIN assets c ON c.id = rel.target_asset_id AND c.tenant_id = $1
		             AND c.asset_type = 'certificate' AND c.deleted_at IS NULL
		WHERE rel.tenant_id = $1 AND rel.source_asset_id = $2 AND rel.relationship_type = 'serves_certificate'
		  AND coalesce(c.properties->'certificate'->>'not_after', c.properties->>'not_after') IS NOT NULL`,
		tenantID.String(), assetID.String())
}

// LoggedCertificateNotAfters returns the end dates the Certificate
// Transparency evidence of the named asset carries.
func (r *ExposureRepository) LoggedCertificateNotAfters(ctx context.Context, tenantID shared.ID, name string) ([]string, error) {
	return r.expiryStrings(ctx, `
		SELECT ev.observed->>'not_after'
		FROM easm_evidence ev
		JOIN assets a ON a.id = ev.asset_id AND a.tenant_id = $1 AND a.deleted_at IS NULL
		WHERE ev.tenant_id = $1 AND lower(a.name) = $2 AND ev.observed->>'not_after' IS NOT NULL`,
		tenantID.String(), name)
}

func (r *ExposureRepository) expiryStrings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("certificate expiry: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("certificate expiry: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *ExposureRepository) expiryIDs(ctx context.Context, query string, args ...any) ([]shared.ID, error) {
	raw, err := r.expiryStrings(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	out := make([]shared.ID, 0, len(raw))
	for _, s := range raw {
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, fmt.Errorf("certificate expiry: %w", err)
		}
		out = append(out, id)
	}
	return out, nil
}
