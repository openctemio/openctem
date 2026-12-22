package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/domainexpiry"
	"github.com/openctemio/openctem/server/pkg/domain/assetfreshness"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
)

// DomainExpiryRepository backs the domain registration expiry check
// (docs/architecture/easm-domain-expiry.md). Resolving, reopening and
// relinking exposures are shared with the other EASM checks.
type DomainExpiryRepository struct {
	*EASMDNSRepository
	exposures *ExposureRepository
}

var _ domainexpiry.Store = (*DomainExpiryRepository)(nil)

// NewDomainExpiryRepository creates the repository.
func NewDomainExpiryRepository(db *DB) *DomainExpiryRepository {
	return &DomainExpiryRepository{EASMDNSRepository: NewEASMDNSRepository(db), exposures: NewExposureRepository(db)}
}

// WithAlerts makes a reopened exposure announce itself.
func (r *DomainExpiryRepository) WithAlerts(a *EASMAlerter) *DomainExpiryRepository {
	r.EASMDNSRepository.WithAlerts(a)
	return r
}

// Registrations returns every row of the tenant's domain assets whose domain
// has a date before the given time, is being deleted by its registry, or has
// an open exposure of this check. All rows of such a domain are returned, so a
// renewal seen on one spelling is known. The same names count as for the DNS
// checks (ownNameSQL), whatever the asset's status: an expired domain stops
// answering and its asset goes stale.
//
// Dates are compared as text, which orders ISO dates; two days of margin
// cover time zones, and the caller judges the exact time.
func (r *DomainExpiryRepository) Registrations(ctx context.Context, tenantID shared.ID, before time.Time) ([]domainexpiry.Registration, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH own AS (
			SELECT a.id, a.name, lower(rtrim(trim(a.name), '.')) AS domain,
			       COALESCE(a.properties->>'expires_at', '') AS expires_at,
			       COALESCE(a.properties->'whois'->>'expires_at', '') AS registry_expires_at,
			       COALESCE(a.properties->'whois'->>'status', '') AS statuses,
			       COALESCE(a.properties->'whois'->>'rdap_status', '') AS lookup_status
			FROM assets a
			LEFT JOIN asset_attributions aa ON aa.asset_id = a.id AND aa.tenant_id = a.tenant_id
			WHERE a.tenant_id = $1 AND a.deleted_at IS NULL AND a.asset_type = 'domain' AND a.status <> 'archived'
			  AND (a.properties ? 'expires_at' OR a.properties ? 'whois')
			  AND `+ownNameSQL("$1", "$2")+`
		), watched AS (
			SELECT domain FROM own
			WHERE (expires_at <> '' AND expires_at < $3) OR (registry_expires_at <> '' AND registry_expires_at < $3)
			   OR statuses ~* '(redemption period|pending delete)'
			UNION
			SELECT e.details->>'domain' FROM exposure_events e
			WHERE e.tenant_id = $1 AND e.source = $4 AND e.state IN `+exposure.OpenStatesSQL+`
		)
		SELECT o.id, o.name, o.expires_at, o.registry_expires_at, o.statuses, o.lookup_status, f.observed_at
		FROM own o
		JOIN watched w ON w.domain = o.domain
		LEFT JOIN asset_attribute_freshness f ON f.tenant_id = $1 AND f.asset_id = o.id AND f.class = $5`,
		tenantID.String(), pq.Array(dnsCheckInventoryStates), before.Add(48*time.Hour).UTC().Format(time.DateOnly),
		domainexpiry.Source, string(assetfreshness.ClassRegistration))
	if err != nil {
		return nil, fmt.Errorf("list domain registrations: %w", err)
	}
	defer rows.Close()
	var out []domainexpiry.Registration
	for rows.Next() {
		var (
			reg          domainexpiry.Registration
			id, statuses string
			lookedUp     sql.NullTime
		)
		if err := rows.Scan(&id, &reg.Name, &reg.ExpiresAt, &reg.RegistryExpiresAt, &statuses, &reg.LookupStatus, &lookedUp); err != nil {
			return nil, fmt.Errorf("scan domain registration: %w", err)
		}
		if reg.AssetID, err = shared.IDFromString(id); err != nil {
			return nil, fmt.Errorf("domain asset id: %w", err)
		}
		if json.Unmarshal([]byte(statuses), &reg.Statuses) != nil {
			reg.Statuses = nil // not a list: no status is known
		}
		reg.LookedUpAt = lookedUp.Time
		out = append(out, reg)
	}
	return out, rows.Err()
}

// OpenExposures implements domainexpiry.Store.
func (r *DomainExpiryRepository) OpenExposures(ctx context.Context, tenantID shared.ID) ([]domainexpiry.OpenExposure, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT fingerprint, COALESCE(details->>'domain', '') FROM exposure_events
		WHERE tenant_id = $1 AND source = $2 AND state IN `+exposure.OpenStatesSQL,
		tenantID.String(), domainexpiry.Source)
	if err != nil {
		return nil, fmt.Errorf("list open domain expiry exposures: %w", err)
	}
	defer rows.Close()
	var out []domainexpiry.OpenExposure
	for rows.Next() {
		var o domainexpiry.OpenExposure
		if err := rows.Scan(&o.Fingerprint, &o.Domain); err != nil {
			return nil, fmt.Errorf("scan open domain expiry exposure: %w", err)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// RelinkExposures implements domainexpiry.Store.
func (r *DomainExpiryRepository) RelinkExposures(ctx context.Context, tenantID shared.ID, source string, links map[string]shared.ID) (int, error) {
	return r.exposures.RelinkExposures(ctx, tenantID, source, links)
}

// LookUpSooner pulls the next registration lookup of the assets to one day
// after the last one. Only a settled lookup moves: one that is paused,
// blocked, failed or already due keeps its own time.
func (r *DomainExpiryRepository) LookUpSooner(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) error {
	ids := make([]string, 0, len(assetIDs))
	for _, id := range assetIDs {
		ids = append(ids, id.String())
	}
	if _, err := r.db.ExecContext(ctx, `
		UPDATE asset_coverage SET next_due_at = last_success_at + interval '1 day', updated_at = now()
		WHERE tenant_id = $1 AND asset_id = ANY($2::uuid[]) AND capability = $3 AND state = 'covered'
		  AND next_due_at > last_success_at + interval '1 day'`,
		tenantID.String(), pq.Array(ids), string(stage.LookupRDAP)); err != nil {
		return fmt.Errorf("bring registration lookups forward: %w", err)
	}
	return nil
}

// TryLockTenant serializes the check for one tenant across API replicas.
func (r *DomainExpiryRepository) TryLockTenant(ctx context.Context, tenantID shared.ID) (func(), bool, error) {
	return tryLeaseLock(ctx, NewControllerLeaseRepository(r.db), "domain_expiry:"+tenantID.String(), easmDNSLeaseTTL)
}
