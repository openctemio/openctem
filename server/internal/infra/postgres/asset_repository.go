package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Default sort order for assets
const defaultSortOrder = "created_at DESC"

// assetListDefaultSort is the asset list default; the list query joins the
// finding-count lateral, so the tie-breaker is qualified.
const assetListDefaultSort = "created_at DESC, a.id DESC"

// providerUnsetSentinel is the value the /assets/stats facet emits for
// assets whose provider column is NULL (via COALESCE(provider, 'unset')).
// The provider filter maps it back to `provider IS NULL` so clicking the
// "unset (N)" facet row returns exactly those N assets.
const providerUnsetSentinel = "unset"

// AssetRepository implements asset.Repository using PostgreSQL.
type AssetRepository struct {
	db          *DB
	limitChecks // assets: Create and the new rows of UpsertBatch (ingest)
}

// NewAssetRepository creates a new AssetRepository.
func NewAssetRepository(db *DB) *AssetRepository {
	return &AssetRepository{db: db}
}

// Create persists a new asset.
func (r *AssetRepository) Create(ctx context.Context, a *asset.Asset) error {
	if err := r.checkLimit(ctx, a.TenantID(), limits.Assets, 1); err != nil {
		return err
	}
	properties, err := json.Marshal(a.Properties())
	if err != nil {
		return fmt.Errorf("failed to marshal properties: %w", err)
	}

	query := `
		INSERT INTO assets (
			id, tenant_id, parent_id, owner_ref, name, asset_type, sub_type, criticality, status,
			scope, exposure, risk_score,
			description, tags, properties,
			provider, external_id, classification, sync_status, last_synced_at, sync_error,
			discovery_source, discovery_tool, discovered_at,
			compliance_scope, data_classification, pii_data_exposed, phi_data_exposed, regulatory_owner_id,
			is_internet_accessible, exposure_changed_at, last_exposure_level,
			first_seen, last_seen, created_at, updated_at,
			lifecycle_paused_until, manual_status_override,
			impact_confidentiality, impact_integrity, impact_availability
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36, $37, $38, $39, $40, $41)
	`

	ownerRefVal := sql.NullString{String: a.OwnerRef(), Valid: a.OwnerRef() != ""}
	_, err = r.db.ExecContext(ctx, query,
		a.ID().String(),
		nullIDValue(a.TenantID()),
		nullIDPtr(a.ParentID()),
		ownerRefVal,
		a.Name(),
		a.Type().String(),
		sql.NullString{String: a.SubType(), Valid: a.SubType() != ""},
		a.Criticality().String(),
		a.Status().String(),
		a.Scope().String(),
		a.Exposure().String(),
		a.RiskScore(),
		a.Description(),
		pq.Array(a.Tags()),
		properties,
		a.Provider().String(),
		nullString(a.ExternalID()),
		nullString(a.Classification()),
		a.SyncStatus().String(),
		nullTime(a.LastSyncedAt()),
		nullString(a.SyncError()),
		nullString(a.DiscoverySource()),
		nullString(a.DiscoveryTool()),
		nullTime(a.DiscoveredAt()),
		pq.Array(a.ComplianceScope()),
		nullString(string(a.DataClassification())),
		a.PIIDataExposed(),
		a.PHIDataExposed(),
		nullIDPtr(a.RegulatoryOwnerID()),
		a.IsInternetAccessible(),
		nullTime(a.ExposureChangedAt()),
		nullString(string(a.LastExposureLevel())),
		a.FirstSeen(),
		a.LastSeen(),
		a.CreatedAt(),
		a.UpdatedAt(),
		nullTime(a.LifecyclePausedUntil()),
		a.ManualStatusOverride(),
		nullString(string(a.ImpactConfidentiality())),
		nullString(string(a.ImpactIntegrity())),
		nullString(string(a.ImpactAvailability())),
	)

	if err != nil {
		if isUniqueViolation(err) {
			return asset.AlreadyExistsError(a.Name())
		}
		return fmt.Errorf("failed to create asset: %w", err)
	}

	return nil
}

// GetByID retrieves an asset by its ID within a tenant.
// Security: Requires tenantID to prevent cross-tenant data access.
func (r *AssetRepository) GetByID(ctx context.Context, tenantID, assetID shared.ID) (*asset.Asset, error) {
	query := r.selectQuery(ctx) + " WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.id = $2"

	row := r.db.QueryRowContext(ctx, query, tenantID.String(), assetID.String())
	a, err := r.scanAsset(row, assetID)
	if err != nil && errors.Is(err, asset.ErrAssetNotFound) {
		// An id of an asset merged into another opens the surviving asset
		// (same tenant only).
		if to, ok := resolveAlias(ctx, r.db, tenantID.String(), assetID.String()); ok {
			return r.scanAsset(r.db.QueryRowContext(ctx, query, tenantID.String(), to), assetID)
		}
	}
	return a, err
}

// GetByIDs loads the given assets of one tenant in one query, keyed by id.
// Ids from another tenant are not returned.
func (r *AssetRepository) GetByIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[string]*asset.Asset, error) {
	result := make(map[string]*asset.Asset, len(ids))
	if len(ids) == 0 {
		return result, nil
	}
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, r.selectQuery(ctx)+" WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.id = ANY($2::uuid[])",
		tenantID.String(), pq.Array(idStrs))
	if err != nil {
		return nil, fmt.Errorf("failed to get assets by ids: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		a, err := r.scanAssetFromRows(rows)
		if err != nil {
			return nil, err
		}
		result[a.ID().String()] = a
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate assets by ids: %w", err)
	}
	return result, nil
}

// The batch read every caller of asset.LoadByIDs relies on.
var _ asset.BatchReader = (*AssetRepository)(nil)

// GetByIDsFollowingMerges is GetByID for many ids at once, keyed by the id
// asked for: an id of an asset merged into another gives the surviving asset.
// Everything stays inside the tenant, and a deleted asset is not returned.
func (r *AssetRepository) GetByIDsFollowingMerges(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]*asset.Asset, error) {
	found, err := r.GetByIDs(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[shared.ID]*asset.Asset, len(ids))
	var missing []string
	for _, id := range ids {
		if a := found[id.String()]; a != nil {
			out[id] = a
		} else {
			missing = append(missing, id.String())
		}
	}
	if len(missing) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT a.alias_id::text, a.asset_id::text FROM asset_aliases a
		JOIN assets t ON t.tenant_id = a.tenant_id AND t.id = a.asset_id AND t.deleted_at IS NULL
		WHERE a.tenant_id = $1 AND a.alias_id = ANY($2::uuid[])`, tenantID.String(), pq.Array(missing))
	if err != nil {
		return nil, fmt.Errorf("failed to read merged asset ids: %w", err)
	}
	defer rows.Close()
	merged := map[shared.ID]shared.ID{}
	survivors := make([]shared.ID, 0, len(missing))
	for rows.Next() {
		var from, to string
		if err := rows.Scan(&from, &to); err != nil {
			return nil, fmt.Errorf("failed to scan a merged asset id: %w", err)
		}
		alias, err := shared.IDFromString(from)
		if err != nil {
			return nil, fmt.Errorf("failed to read a merged asset id: %w", err)
		}
		survivor, err := shared.IDFromString(to)
		if err != nil {
			return nil, fmt.Errorf("failed to read a surviving asset id: %w", err)
		}
		merged[alias] = survivor
		survivors = append(survivors, survivor)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate merged asset ids: %w", err)
	}
	if found, err = r.GetByIDs(ctx, tenantID, survivors); err != nil {
		return nil, err
	}
	for alias, survivor := range merged {
		if a := found[survivor.String()]; a != nil {
			out[alias] = a
		}
	}
	return out, nil
}

// GetDisplayInfoByIDs returns id/name/type for the given assets of one tenant
// in a single query. Unlike GetByID it skips the per-asset LATERAL finding
// aggregate and the wide column list, which a caller that only labels rows
// (the findings list) never reads.
func (r *AssetRepository) GetDisplayInfoByIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]asset.DisplayInfo, error) {
	result := make(map[shared.ID]asset.DisplayInfo, len(ids))
	if len(ids) == 0 {
		return result, nil
	}

	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}

	rows, err := r.db.QueryContext(ctx,
		`SELECT a.id, a.name, a.asset_type, COALESCE(a.is_crown_jewel, false), `+asset.InternetFacingSQL("a")+`,
			COALESCE(a.out_of_scope_kind, ''), out_of_scope_hides(a.out_of_scope_kind)
		 FROM assets a WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.id = ANY($2::uuid[])`,
		tenantID.String(), pq.Array(idStrs))
	if err != nil {
		return nil, fmt.Errorf("failed to batch get asset display info: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			idStr, name, assetType, scopeKind string
			crown, internet, hidden           bool
		)
		if err := rows.Scan(&idStr, &name, &assetType, &crown, &internet, &scopeKind, &hidden); err != nil {
			return nil, fmt.Errorf("failed to scan asset display info: %w", err)
		}
		id, err := shared.IDFromString(idStr)
		if err != nil {
			return nil, fmt.Errorf("invalid asset id %q: %w", idStr, err)
		}
		result[id] = asset.DisplayInfo{ID: id, Name: name, Type: asset.AssetType(assetType), CrownJewel: crown, InternetFacing: internet, OutOfScopeKind: scopeKind, OutOfScope: hidden}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate asset display info: %w", err)
	}
	return result, nil
}

// GetByExternalID retrieves an asset by external ID and provider.
func (r *AssetRepository) GetByExternalID(ctx context.Context, tenantID shared.ID, provider asset.Provider, externalID string) (*asset.Asset, error) {
	query := r.selectQuery(ctx) + " WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.provider = $2 AND a.external_id = $3"

	row := r.db.QueryRowContext(ctx, query, tenantID.String(), provider.String(), externalID)
	return r.scanAsset(row, shared.ID{})
}

// FindByExternalID finds an asset by external_id across all providers.
// Used for correlation (RFC-001) when provider is unknown.
// Returns nil (no error) if not found.
func (r *AssetRepository) FindByExternalID(ctx context.Context, tenantID shared.ID, externalID string) (*asset.Asset, error) {
	if externalID == "" {
		return nil, nil
	}
	query := r.selectQuery(ctx) + " WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.external_id = $2 LIMIT 1"
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), externalID)
	a, err := r.scanAsset(row, shared.ID{})
	if err != nil {
		if errors.Is(err, asset.ErrAssetNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("find by external_id: %w", err)
	}
	return a, nil
}

// FindByPropertyValue finds an asset by a specific top-level property value.
// Used for correlation (RFC-001) — e.g., certificate fingerprint.
// Only allows pre-defined safe keys to prevent injection.
// Returns nil (no error) if not found.
func (r *AssetRepository) FindByPropertyValue(ctx context.Context, tenantID shared.ID, key, value string) (*asset.Asset, error) {
	if key == "" || value == "" {
		return nil, nil
	}
	// Whitelist safe property keys for correlation
	safeKeys := map[string]bool{
		"fingerprint":   true,
		"serial_number": true,
		"account_id":    true,
		"arn":           true,
		"bundle_id":     true,
	}
	if !safeKeys[key] {
		return nil, fmt.Errorf("unsupported property key for correlation: %s", key)
	}

	// Use a parameterized JSONB key access (a.properties ->> $3) instead
	// of string concatenation. The whitelist above already constrains
	// the value, but parameterising the key removes the SQL injection
	// pattern entirely — defense-in-depth so a future "let users add
	// custom correlation keys" feature can't accidentally introduce a
	// vulnerability.
	query := r.selectQuery(ctx) + " WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.properties ->> $3 = $2 LIMIT 1"
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), value, key)
	a, err := r.scanAsset(row, shared.ID{})
	if err != nil {
		if errors.Is(err, asset.ErrAssetNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("find by property %s: %w", key, err)
	}
	return a, nil
}

// GetByName retrieves an asset by name within a tenant.
func (r *AssetRepository) GetByName(ctx context.Context, tenantID shared.ID, name string) (*asset.Asset, error) {
	query := r.selectQuery(ctx) + " WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.name = $2"

	row := r.db.QueryRowContext(ctx, query, tenantID.String(), name)
	return r.scanAsset(row, shared.ID{})
}

// FindByIP finds an existing asset that matches the given IP address: its
// name, or an address its properties record (addressPredicate).
// Returns nil (no error) if no match found.
func (r *AssetRepository) FindByIP(ctx context.Context, tenantID shared.ID, ip string) (*asset.Asset, error) {
	query := r.selectQuery(ctx) + ` WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND (
		a.name = $2
		OR ` + addressPredicate("$2", false) + `
	) LIMIT 1`

	row := r.db.QueryRowContext(ctx, query, tenantID.String(), ip)
	a, err := r.scanAsset(row, shared.ID{})
	if err != nil {
		if errors.Is(err, asset.ErrAssetNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to find asset by IP: %w", err)
	}
	return a, nil
}

// FindByHostname finds an existing asset that matches the given hostname.
// Searches: name (exact), properties->>'hostname'.
// Returns nil (no error) if no match found.
func (r *AssetRepository) FindByHostname(ctx context.Context, tenantID shared.ID, hostname string) (*asset.Asset, error) {
	query := r.selectQuery(ctx) + ` WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND (
		a.name = $2
		OR a.properties->>'hostname' = $2
	) LIMIT 1`

	row := r.db.QueryRowContext(ctx, query, tenantID.String(), hostname)
	a, err := r.scanAsset(row, shared.ID{})
	if err != nil {
		if errors.Is(err, asset.ErrAssetNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to find asset by hostname: %w", err)
	}
	return a, nil
}

// FindByIPs finds all assets that have ANY of the given IPs.
// Returns map[ip][]Asset — an IP can match multiple assets.
// Uses GIN index on properties->'ip_addresses' for performance.
// Part of RFC-001: Asset Identity Resolution.
func (r *AssetRepository) FindByIPs(ctx context.Context, tenantID shared.ID, ips []string) (map[string][]*asset.Asset, error) {
	if len(ips) == 0 {
		return make(map[string][]*asset.Asset), nil
	}

	query := r.selectQuery(ctx) + ` WHERE a.deleted_at IS NULL AND a.tenant_id = $1
		AND a.asset_type IN ('host', 'ip_address')
		AND (
			a.name = ANY($2)
			OR ` + addressPredicate("$2", true) + `
		)`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), pq.Array(ips))
	if err != nil {
		return nil, fmt.Errorf("failed to find assets by IPs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := make(map[string][]*asset.Asset)
	for rows.Next() {
		a, scanErr := r.scanAssetFromRows(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		// Map this asset to each IP it matches
		for _, ip := range ips {
			if assetMatchesIP(a, ip) {
				result[ip] = append(result[ip], a)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate assets by IPs: %w", err)
	}
	return result, nil
}

// FindNetworkDevicesByIPs finds the tenant's network devices (network
// assets of a device sub-type) named by, or recording, any of the IPs.
// Returns map[ip][]Asset.
func (r *AssetRepository) FindNetworkDevicesByIPs(ctx context.Context, tenantID shared.ID, ips []string) (map[string][]*asset.Asset, error) {
	if len(ips) == 0 {
		return make(map[string][]*asset.Asset), nil
	}
	query := r.selectQuery(ctx) + ` WHERE a.deleted_at IS NULL AND a.tenant_id = $1
		AND a.asset_type = 'network' AND a.sub_type = ANY($3)
		AND (
			a.name = ANY($2)
			OR ` + addressPredicate("$2", true) + `
		)
		LIMIT 100`
	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), pq.Array(ips), pq.Array(asset.NetworkDeviceSubTypes()))
	if err != nil {
		return nil, fmt.Errorf("failed to find network devices by IPs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	result := make(map[string][]*asset.Asset)
	for rows.Next() {
		a, scanErr := r.scanAssetFromRows(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		for _, ip := range ips {
			if assetMatchesIP(a, ip) {
				result[ip] = append(result[ip], a)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate network devices by IPs: %w", err)
	}
	return result, nil
}

// assetMatchesIP checks if an asset is named by, or records, the given IP.
func assetMatchesIP(a *asset.Asset, ip string) bool {
	return a.Name() == ip || slices.Contains(asset.IPAddresses(a.Properties()), ip)
}

// addressPredicate is the SQL condition "the row records an address of
// param" over ip_addresses and every synonym of it (asset.AddressPropertyKeys:
// rows written before the property normalisation still hold them). jsonb ?
// and ?| match a string value and an array element alike; an object holds
// its address under "address" (the CTIS technical ip_address block). The
// keys come from the generated registry, never from input.
func addressPredicate(param string, anyOf bool) string {
	op, eq := "?", "= "+param
	if anyOf {
		op, eq = "?|", "= ANY("+param+")"
	}
	parts := make([]string, 0, 2*len(asset.AddressPropertyKeys()))
	for _, k := range asset.AddressPropertyKeys() {
		parts = append(parts,
			fmt.Sprintf("a.properties->'%s' %s %s", k, op, param),
			fmt.Sprintf("a.properties->'%s'->>'address' %s", k, eq))
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

// FindRepositoryByRepoName finds a repository asset whose name ends with the given repo name.
// This handles matching sensor-created assets like "github.com-org/suborg/repo" with repo name "repo".
// NOTE: This only matches by repo name, use FindRepositoryByFullName for more precise matching.
func (r *AssetRepository) FindRepositoryByRepoName(ctx context.Context, tenantID shared.ID, repoName string) (*asset.Asset, error) {
	// Search for repository assets where:
	// 1. Name ends with "/repoName" (e.g., "github.com-org/suborg/repo" matches "repo")
	// 2. Or name ends with "-repoName" for some formats
	// 3. Or exact match
	query := r.selectQuery(ctx) + `
		WHERE a.deleted_at IS NULL AND a.tenant_id = $1
		AND a.asset_type IN ('repository', 'code_repo')
		AND (
			a.name = $2
			OR a.name LIKE $3
			OR a.name LIKE $4
		)
		ORDER BY a.created_at DESC
		LIMIT 1
	`

	escaped := escapeLikePattern(repoName)
	suffixSlash := "%/" + escaped // matches "org/repo" or "github.com-org/repo"
	suffixDash := "%-" + escaped  // matches "something-repo"

	row := r.db.QueryRowContext(ctx, query, tenantID.String(), repoName, suffixSlash, suffixDash)
	return r.scanAsset(row, shared.ID{})
}

// FindRepositoryByFullName finds a repository asset that matches the given full name (org/repo format).
// It searches for assets whose name or external_id ends with the full org/repo pattern.
// This is more precise than FindRepositoryByRepoName as it considers the organization.
func (r *AssetRepository) FindRepositoryByFullName(ctx context.Context, tenantID shared.ID, fullName string) (*asset.Asset, error) {
	// Search for repository assets where name or external_id contains the full name pattern
	// e.g., "github.com/openctemio/sdk-go" should match fullName "openctemio/sdk"
	query := r.selectQuery(ctx) + `
		WHERE a.deleted_at IS NULL AND a.tenant_id = $1
		AND a.asset_type IN ('repository', 'code_repo')
		AND (
			a.name LIKE $2
			OR a.external_id = $3
			OR a.external_id LIKE $4
		)
		ORDER BY a.created_at DESC
		LIMIT 1
	`

	// Match names that end with the fullName pattern
	escaped := escapeLikePattern(fullName)
	namePattern := "%/" + escaped // matches "github.com/openctemio/sdk-go" for "openctemio/sdk"
	externalIdPattern := "%/" + escaped

	row := r.db.QueryRowContext(ctx, query, tenantID.String(), namePattern, fullName, externalIdPattern)
	return r.scanAsset(row, shared.ID{})
}

// exploitSignalClause marks a finding with an exploitation signal: in CISA
// KEV, EPSS at or above asset.ExploitEPSSThreshold, or a known exploit.
const exploitSignalClause = `(f.is_in_kev OR f.exploit_available OR COALESCE(f.epss_score, 0) >= 0.5)`

// selectQuery is the asset row with its open-findings counts. The counts
// follow the findings list's pentest member rule for the viewer recorded in
// ctx (shared.WithFindingViewer): a member counts a pentest finding only
// when on its campaign; an administrator and work not on behalf of a person
// count every finding.
func (r *AssetRepository) selectQuery(ctx context.Context) string {
	return `
		SELECT a.id, a.tenant_id, a.parent_id, a.owner_ref, a.name, a.asset_type, a.sub_type, a.criticality, a.status,
			   a.scope, a.exposure, a.risk_score,
			   COALESCE(fc.finding_count, 0) as finding_count,
			   COALESCE(fc.finding_critical, 0) as finding_critical,
			   COALESCE(fc.finding_high, 0) as finding_high,
			   COALESCE(fc.finding_medium, 0) as finding_medium,
			   COALESCE(fc.finding_low, 0) as finding_low,
			   COALESCE(fc.finding_info, 0) as finding_info,
			   COALESCE(fc.finding_critical_x, 0) as finding_critical_x,
			   COALESCE(fc.finding_high_x, 0) as finding_high_x,
			   COALESCE(fc.finding_medium_x, 0) as finding_medium_x,
			   COALESCE(fc.finding_low_x, 0) as finding_low_x,
			   a.description, a.tags, a.properties,
			   a.provider, a.external_id, a.classification, a.sync_status, a.last_synced_at, a.sync_error,
			   a.discovery_source, a.discovery_tool, a.discovered_at,
			   a.compliance_scope, a.data_classification, a.pii_data_exposed, a.phi_data_exposed, a.regulatory_owner_id,
			   a.is_internet_accessible, a.exposure_changed_at, a.last_exposure_level,
			   a.first_seen, a.last_seen, a.created_at, a.updated_at,
			   a.lifecycle_paused_until, a.manual_status_override,
			   a.impact_confidentiality, a.impact_integrity, a.impact_availability,
			   a.is_crown_jewel,
			   a.risk_scored_at,
			   EXISTS (SELECT 1 FROM asset_risk_queue q WHERE q.asset_id = a.id AND q.tenant_id = a.tenant_id AND q.enqueued_at <= now()) AS risk_score_pending,
			   COALESCE(a.out_of_scope_kind, '') AS out_of_scope_kind, out_of_scope_hides(a.out_of_scope_kind) AS out_of_scope
		FROM assets a
		-- LATERAL correlates the finding aggregate to each selected asset (and its
		-- tenant), so it runs indexed per-row via idx_findings_tenant_asset_status
		-- instead of materializing a full-findings-table GROUP BY on every asset
		-- read. Decisive for single GetByID and multi-tenant deployments; asset_id
		-- is globally unique so the counts are identical to the old join.
		LEFT JOIN LATERAL (
			SELECT
				COUNT(*) as finding_count,
				COUNT(*) FILTER (WHERE f.severity = 'critical') as finding_critical,
				COUNT(*) FILTER (WHERE f.severity = 'high') as finding_high,
				COUNT(*) FILTER (WHERE f.severity = 'medium') as finding_medium,
				COUNT(*) FILTER (WHERE f.severity = 'low') as finding_low,
				COUNT(*) FILTER (WHERE f.severity IN ('info', 'none')) as finding_info,
				COUNT(*) FILTER (WHERE f.severity = 'critical' AND ` + exploitSignalClause + `) as finding_critical_x,
				COUNT(*) FILTER (WHERE f.severity = 'high' AND ` + exploitSignalClause + `) as finding_high_x,
				COUNT(*) FILTER (WHERE f.severity = 'medium' AND ` + exploitSignalClause + `) as finding_medium_x,
				COUNT(*) FILTER (WHERE f.severity = 'low' AND ` + exploitSignalClause + `) as finding_low_x
			FROM findings f
			WHERE f.asset_id = a.id AND f.tenant_id = a.tenant_id AND ` + vulnerability.OpenStatusSQL("f.status") + ` AND ` + vulnerability.NotHeldSQL("f.verification_state") + ` AND NOT f.branch_only
			  AND ` + pentestVisibilityCond(ctx, "f", "a.tenant_id") + `
		) fc ON true
	`
}

// assetTagChangeSQL is the stored tags with $44 removed and $43 appended
// (first position wins, no duplicates). In an UPDATE, "tags" is the row's
// current value: under concurrent writers it is re-read after the row lock.
// $13 (the copy's list) stands in only for a NULL column.
const assetTagChangeSQL = `(SELECT COALESCE(array_agg(x.t ORDER BY x.o), '{}'::text[])
		FROM (SELECT u.t, min(u.o) AS o
		      FROM unnest(COALESCE(tags, $13::text[]) || COALESCE($43::text[], '{}'::text[])) WITH ORDINALITY AS u(t, o)
		      WHERE NOT (u.t = ANY(COALESCE($44::text[], '{}'::text[])))
		      GROUP BY u.t) x)`

// assetExpectedSQL keeps an update from overwriting a field someone else changed
// (asset.ExpectStored); the row is locked, so it compares the current values.
const assetExpectedSQL = `
		  AND ($42::jsonb IS NULL OR jsonb_build_object(
		       'name', name, 'description', COALESCE(description, ''), 'criticality', criticality,
		       'scope', scope, 'exposure', exposure, 'owner_ref', COALESCE(owner_ref, ''),
		       'impact_confidentiality', COALESCE(impact_confidentiality, ''),
		       'impact_integrity', COALESCE(impact_integrity, ''),
		       'impact_availability', COALESCE(impact_availability, '')) @> $42::jsonb)`

// Update updates an existing asset.
func (r *AssetRepository) Update(ctx context.Context, a *asset.Asset) error { //nolint:cyclop // one statement and its arguments
	properties, err := json.Marshal(a.Properties())
	if err != nil {
		return fmt.Errorf("failed to marshal properties: %w", err)
	}

	// A tag change made with ChangeTags is applied to the stored list in
	// the statement (the row lock makes concurrent changes queue), so a tag
	// stored by another writer after this copy was loaded stays.
	change, hasChange := a.PendingTagChange()
	tagsSQL := "$13"
	if hasChange {
		tagsSQL = assetTagChangeSQL
	}
	// The former name goes to the state history in the same statement, so a
	// rename never stays without it. "old" locks the row first and is joined:
	// the update waits for it and then sees the current row.
	query := `
		WITH old AS (
			SELECT id AS old_id, name AS old_name FROM assets
			 WHERE id = $1 AND tenant_id = $34 AND deleted_at IS NULL
			   FOR NO KEY UPDATE
		), done AS (
		UPDATE assets
		SET parent_id = $2, owner_ref = $3, name = $4, asset_type = $5, sub_type = $6, criticality = $7, status = $8,
		    scope = $9, exposure = $10, risk_score = $11,
		    description = $12, tags = ` + tagsSQL + `, properties = $14,
		    provider = $15, external_id = $16, classification = $17, sync_status = $18, last_synced_at = $19, sync_error = $20,
		    discovery_source = $21, discovery_tool = $22, discovered_at = $23,
		    compliance_scope = $24, data_classification = $25, pii_data_exposed = $26, phi_data_exposed = $27, regulatory_owner_id = $28,
		    is_internet_accessible = $29, exposure_changed_at = $30, last_exposure_level = $31,
		    last_seen = $32, updated_at = $33,
		    lifecycle_paused_until = $35, manual_status_override = $36,
		    impact_confidentiality = $37, impact_integrity = $38, impact_availability = $39
		FROM old
		WHERE id = old_id AND tenant_id = $34 AND deleted_at IS NULL` + assetExpectedSQL + `
		RETURNING id, tenant_id, name, old_name, tags
		), history AS (
			INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source, reason)
			SELECT tenant_id, id, 'renamed', 'name', old_name, name, $40::text, NULLIF($41::text, '')
			  FROM done WHERE name <> old_name
		)
		SELECT tags FROM done
	`
	_, renameSource, renameReason := a.Renamed()

	updateOwnerRef := sql.NullString{String: a.OwnerRef(), Valid: a.OwnerRef() != ""}
	args := []any{
		a.ID().String(),
		nullIDPtr(a.ParentID()),
		updateOwnerRef,
		a.Name(),
		a.Type().String(),
		sql.NullString{String: a.SubType(), Valid: a.SubType() != ""},
		a.Criticality().String(),
		a.Status().String(),
		a.Scope().String(),
		a.Exposure().String(),
		a.RiskScore(),
		a.Description(),
		pq.Array(a.Tags()),
		properties,
		a.Provider().String(),
		nullString(a.ExternalID()),
		nullString(a.Classification()),
		a.SyncStatus().String(),
		nullTime(a.LastSyncedAt()),
		nullString(a.SyncError()),
		nullString(a.DiscoverySource()),
		nullString(a.DiscoveryTool()),
		nullTime(a.DiscoveredAt()),
		pq.Array(a.ComplianceScope()),
		nullString(string(a.DataClassification())),
		a.PIIDataExposed(),
		a.PHIDataExposed(),
		nullIDPtr(a.RegulatoryOwnerID()),
		a.IsInternetAccessible(),
		nullTime(a.ExposureChangedAt()),
		nullString(string(a.LastExposureLevel())),
		a.LastSeen(),
		a.UpdatedAt(),
		a.TenantID().String(),
		nullTime(a.LifecyclePausedUntil()),
		a.ManualStatusOverride(),
		nullString(string(a.ImpactConfidentiality())),
		nullString(string(a.ImpactIntegrity())),
		nullString(string(a.ImpactAvailability())),
		string(renameSource),
		renameReason,
		nil,
	}
	expected := a.ExpectedStored()
	if len(expected) > 0 {
		raw, err := json.Marshal(expected)
		if err != nil {
			return fmt.Errorf("marshal expected values: %w", err)
		}
		args[len(args)-1] = string(raw)
	}
	if hasChange {
		args = append(args, pq.Array(change.Add), pq.Array(change.Remove))
	}
	var stored []string
	err = r.db.QueryRowContext(ctx, query, args...).Scan(pq.Array(&stored))
	if errors.Is(err, sql.ErrNoRows) {
		if len(expected) > 0 {
			// Gone, or changed by someone else since this copy was loaded.
			cur, gerr := r.GetByID(ctx, a.TenantID(), a.ID())
			if gerr != nil {
				return gerr
			}
			if cerr := cur.ExpectStored(expected); cerr != nil {
				return cerr
			}
		}
		return asset.NotFoundError(a.ID())
	}
	if err != nil {
		return fmt.Errorf("failed to update asset: %w", err)
	}
	if hasChange {
		a.SetStoredTags(stored)
	}
	return nil
}

// PauseReactivated implements asset.LifecycleRepository.
func (r *AssetRepository) PauseReactivated(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID, until time.Time) error {
	if len(assetIDs) == 0 {
		return nil
	}
	if _, err := r.db.ExecContext(ctx, `
		UPDATE assets SET lifecycle_paused_until = $3
		 WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND deleted_at IS NULL AND status <> 'active'
		   AND (lifecycle_paused_until IS NULL OR lifecycle_paused_until < $3)`,
		tenantID.String(), pq.Array(coverageIDStrings(assetIDs)), until.UTC()); err != nil {
		return fmt.Errorf("pause lifecycle of reactivated assets: %w", err)
	}
	return nil
}

// SnoozeLifecycle implements asset.LifecycleRepository.
// RFC-004 Phase 0.
//
// Direct UPDATE rather than load-modify-save so we do not have to
// extend the scan workflow just for two fields. The query is a
// single statement that atomically sets the pause column and —
// when reactivate is true — reactivates stale/inactive assets in
// one go. Archived assets are explicitly excluded: archived is a
// terminal state only a manual Activate can undo.
func (r *AssetRepository) SnoozeLifecycle(
	ctx context.Context,
	tenantID, assetID shared.ID,
	pausedUntil *time.Time,
	reactivate bool,
) error {
	var pausedUntilArg any
	if pausedUntil != nil {
		pausedUntilArg = *pausedUntil
	} else {
		pausedUntilArg = nil
	}

	// CASE expression below keeps archived assets untouched while
	// reactivating stale/inactive ones when the caller asks. The
	// reactivate flag threads through as a parameter so the CASE
	// branches collapse to a no-op at the DB level when it is
	// false.
	query := `
		UPDATE assets SET
			lifecycle_paused_until = $3,
			status = CASE
				WHEN $4::boolean = true
				  AND status IN ('stale', 'inactive')
				THEN 'active'
				ELSE status
			END,
			updated_at = NOW()
		WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL
	`
	result, err := r.db.ExecContext(ctx, query,
		tenantID.String(),
		assetID.String(),
		pausedUntilArg,
		reactivate,
	)
	if err != nil {
		return fmt.Errorf("snooze asset lifecycle: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return asset.NotFoundError(assetID)
	}
	return nil
}

// List retrieves assets with filtering, sorting, and pagination.
func (r *AssetRepository) List(
	ctx context.Context,
	filter asset.Filter,
	opts asset.ListOptions,
	page pagination.Pagination,
) (pagination.Result[*asset.Asset], error) {
	baseQuery := r.selectQuery(ctx)
	countQuery := `SELECT COUNT(*) FROM assets a`

	whereClause, args := r.buildWhereClause(filter)

	if whereClause != "" {
		baseQuery += " WHERE " + whereClause
		countQuery += " WHERE " + whereClause
	}

	// Apply sorting (default to created_at DESC)
	orderBy := assetListDefaultSort
	if opts.Sort != nil && !opts.Sort.IsEmpty() {
		orderBy = opts.Sort.SQLWithDefaultAndTieBreaker(assetListDefaultSort, "a.id")
	}
	baseQuery += " ORDER BY " + orderBy
	baseQuery += fmt.Sprintf(" LIMIT %d OFFSET %d", page.Limit(), page.Offset())

	var total int64
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return pagination.Result[*asset.Asset]{}, fmt.Errorf("failed to count assets: %w", err)
	}

	rows, err := r.db.QueryContext(ctx, baseQuery, args...)
	if err != nil {
		return pagination.Result[*asset.Asset]{}, fmt.Errorf("failed to query assets: %w", err)
	}
	defer rows.Close()

	var assets []*asset.Asset
	for rows.Next() {
		a, err := r.scanAssetFromRows(rows)
		if err != nil {
			return pagination.Result[*asset.Asset]{}, err
		}
		assets = append(assets, a)
	}

	if err := rows.Err(); err != nil {
		return pagination.Result[*asset.Asset]{}, fmt.Errorf("failed to iterate assets: %w", err)
	}

	return pagination.NewResult(assets, total, page), nil
}

// ListAfterID returns up to limit assets matching filter with an id above
// afterID (all when afterID is empty), in id order, without a total count.
// Background jobs that read every asset of a kind page with it: keyset
// paging costs the same for the last page as for the first, where
// LIMIT/OFFSET plus a COUNT per page grows with the tenant (quadratic over a
// full read) and can skip or repeat rows inserted meanwhile.
func (r *AssetRepository) ListAfterID(ctx context.Context, filter asset.Filter, afterID string, limit int) ([]*asset.Asset, error) {
	if filter.TenantID == nil || *filter.TenantID == "" {
		return nil, fmt.Errorf("%w: tenant is required", shared.ErrValidation)
	}
	if limit <= 0 {
		limit = 500
	}
	whereClause, args := r.buildWhereClause(filter)
	if afterID != "" {
		args = append(args, afterID)
		cond := fmt.Sprintf("a.id > $%d", len(args))
		if whereClause != "" {
			whereClause += " AND " + cond
		} else {
			whereClause = cond
		}
	}
	query := r.selectQuery(ctx)
	if whereClause != "" {
		query += " WHERE " + whereClause
	}
	query += fmt.Sprintf(" ORDER BY a.id LIMIT %d", limit)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query assets: %w", err)
	}
	defer rows.Close()
	var out []*asset.Asset
	for rows.Next() {
		a, err := r.scanAssetFromRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate assets: %w", err)
	}
	return out, nil
}

// IDsByNames returns the ids of the tenant's live assets by exact name (a
// pasted list is matched with it). Names are unique per tenant.
func (r *AssetRepository) IDsByNames(ctx context.Context, tenantID shared.ID, names []string) (map[string]shared.ID, error) {
	out := make(map[string]shared.ID, len(names))
	if len(names) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT a.name, a.id FROM assets a WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.name = ANY($2)`,
		tenantID.String(), pq.Array(names))
	if err != nil {
		return nil, fmt.Errorf("failed to query asset ids by name: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var id shared.ID
		if err := rows.Scan(&name, &id); err != nil {
			return nil, fmt.Errorf("failed to scan asset id: %w", err)
		}
		out[name] = id
	}
	return out, rows.Err()
}

// MatchingIDs returns up to limit ids of the assets matching filter with an
// id above afterID, in id order. The group rule evaluator pages with it: the
// ids are all it needs, so no asset row is built.
func (r *AssetRepository) MatchingIDs(ctx context.Context, filter asset.Filter, afterID string, limit int) ([]shared.ID, error) {
	if filter.TenantID == nil || *filter.TenantID == "" {
		return nil, fmt.Errorf("%w: tenant is required", shared.ErrValidation)
	}
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	whereClause, args := r.buildWhereClause(filter)
	if afterID != "" {
		args = append(args, afterID)
		cond := fmt.Sprintf("a.id > $%d", len(args))
		if whereClause != "" {
			whereClause += " AND " + cond
		} else {
			whereClause = cond
		}
	}
	query := `SELECT a.id FROM assets a`
	if whereClause != "" {
		query += " WHERE " + whereClause
	}
	query += fmt.Sprintf(" ORDER BY a.id LIMIT %d", limit)
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query asset ids: %w", err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("failed to scan asset id: %w", err)
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate asset ids: %w", err)
	}
	return out, nil
}

// Count returns the total number of assets matching the filter.
func (r *AssetRepository) Count(ctx context.Context, filter asset.Filter) (int64, error) {
	query := `SELECT COUNT(*) FROM assets a`

	whereClause, args := r.buildWhereClause(filter)
	if whereClause != "" {
		query += " WHERE " + whereClause
	}

	var count int64
	err := r.db.QueryRowContext(ctx, query, args...).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count assets: %w", err)
	}

	return count, nil
}

// ExistsByName checks if an asset with the given name exists within a tenant.
// Security: Requires tenantID to prevent cross-tenant enumeration.
func (r *AssetRepository) ExistsByName(ctx context.Context, tenantID shared.ID, name string) (bool, error) {
	query := `SELECT EXISTS(SELECT 1 FROM assets WHERE deleted_at IS NULL AND tenant_id = $1 AND name = $2)`

	var exists bool
	err := r.db.QueryRowContext(ctx, query, tenantID.String(), name).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("failed to check asset existence: %w", err)
	}

	return exists, nil
}

// Helper methods

func (r *AssetRepository) scanAsset(row *sql.Row, assetID shared.ID) (*asset.Asset, error) {
	a, err := r.doScan(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, asset.NotFoundError(assetID)
		}
		return nil, fmt.Errorf("failed to scan asset: %w", err)
	}
	return a, nil
}

func (r *AssetRepository) scanAssetFromRows(rows *sql.Rows) (*asset.Asset, error) {
	return r.doScan(rows.Scan)
}

func (r *AssetRepository) doScan(scan func(dest ...any) error) (*asset.Asset, error) {
	var (
		idStr           string
		tenantIDStr     sql.NullString
		parentIDStr     sql.NullString
		ownerRef        sql.NullString
		name            string
		assetType       string
		subType         sql.NullString
		criticality     string
		status          string
		scope           string
		exposure        string
		riskScore       int
		findingCount    int
		findingCritical int
		findingHigh     int
		findingMedium   int
		findingLow      int
		findingInfo     int
		findingCritX    int
		findingHighX    int
		findingMediumX  int
		findingLowX     int
		description     sql.NullString
		tags            pq.StringArray
		properties      []byte
		provider        sql.NullString
		externalID      sql.NullString
		classification  sql.NullString
		syncStatus      sql.NullString
		lastSyncedAt    sql.NullTime
		syncError       sql.NullString
		discoverySource sql.NullString
		discoveryTool   sql.NullString
		discoveredAt    sql.NullTime
		// CTEM fields
		complianceScope      pq.StringArray
		dataClassification   sql.NullString
		piiDataExposed       bool
		phiDataExposed       bool
		regulatoryOwnerIDStr sql.NullString
		isInternetAccessible bool
		exposureChangedAt    sql.NullTime
		lastExposureLevel    sql.NullString
		// Timestamps
		firstSeen time.Time
		lastSeen  time.Time
		createdAt time.Time
		updatedAt time.Time
		// Lifecycle columns (migration 000165). Null lifecycle_paused_until
		// is the common case — most assets have never been snoozed.
		lifecyclePausedUntil sql.NullTime
		manualStatusOverride bool
		// CIA impact rating (Scoping critical-asset register). Nullable —
		// most assets have not been rated yet.
		impactConfidentiality sql.NullString
		impactIntegrity       sql.NullString
		impactAvailability    sql.NullString
		isCrownJewel          bool
		riskScoredAt          sql.NullTime
		riskScorePending      bool
		outOfScopeKind        string
		outOfScope            bool
	)

	err := scan(
		&idStr, &tenantIDStr, &parentIDStr, &ownerRef, &name, &assetType, &subType, &criticality, &status,
		&scope, &exposure, &riskScore, &findingCount,
		&findingCritical, &findingHigh, &findingMedium, &findingLow, &findingInfo,
		&findingCritX, &findingHighX, &findingMediumX, &findingLowX,
		&description, &tags, &properties,
		&provider, &externalID, &classification, &syncStatus, &lastSyncedAt, &syncError,
		&discoverySource, &discoveryTool, &discoveredAt,
		&complianceScope, &dataClassification, &piiDataExposed, &phiDataExposed, &regulatoryOwnerIDStr,
		&isInternetAccessible, &exposureChangedAt, &lastExposureLevel,
		&firstSeen, &lastSeen, &createdAt, &updatedAt,
		&lifecyclePausedUntil, &manualStatusOverride,
		&impactConfidentiality, &impactIntegrity, &impactAvailability,
		&isCrownJewel,
		&riskScoredAt, &riskScorePending,
		&outOfScopeKind, &outOfScope,
	)
	if err != nil {
		return nil, err
	}

	a, err := r.reconstructAsset(
		idStr, tenantIDStr, parentIDStr, ownerRef, name, assetType, subType.String, criticality, status,
		scope, exposure, riskScore, findingCount,
		description, tags, properties,
		provider, externalID, classification, syncStatus, lastSyncedAt, syncError,
		discoverySource, discoveryTool, discoveredAt,
		complianceScope, dataClassification, piiDataExposed, phiDataExposed, regulatoryOwnerIDStr,
		isInternetAccessible, exposureChangedAt, lastExposureLevel,
		firstSeen, lastSeen, createdAt, updatedAt,
		lifecyclePausedUntil, manualStatusOverride,
		impactConfidentiality, impactIntegrity, impactAvailability,
	)
	if err != nil {
		return nil, err
	}

	a.SetCrownJewel(isCrownJewel)
	var scoredAt *time.Time
	if riskScoredAt.Valid {
		t := riskScoredAt.Time
		scoredAt = &t
	}
	a.SetRiskFreshness(scoredAt, riskScorePending)
	a.SetOutOfScope(outOfScopeKind, outOfScope)
	a.SetFindingSeverityCounts(&asset.FindingSeverityCounts{
		Critical: findingCritical,
		High:     findingHigh,
		Medium:   findingMedium,
		Low:      findingLow,
		Info:     findingInfo,

		CriticalExploitable: findingCritX,
		HighExploitable:     findingHighX,
		MediumExploitable:   findingMediumX,
		LowExploitable:      findingLowX,
	})

	return a, nil
}

func (r *AssetRepository) reconstructAsset(
	idStr string,
	tenantIDStr, parentIDStr, ownerRefStr sql.NullString,
	name, assetTypeStr, subTypeStr, criticalityStr, statusStr string,
	scopeStr, exposureStr string,
	riskScore, findingCount int,
	description sql.NullString,
	tags pq.StringArray,
	propertiesBytes []byte,
	provider sql.NullString,
	externalID, classification sql.NullString,
	syncStatus sql.NullString,
	lastSyncedAt sql.NullTime,
	syncError sql.NullString,
	discoverySource, discoveryTool sql.NullString,
	discoveredAt sql.NullTime,
	// CTEM fields
	complianceScope pq.StringArray,
	dataClassification sql.NullString,
	piiDataExposed, phiDataExposed bool,
	regulatoryOwnerIDStr sql.NullString,
	isInternetAccessible bool,
	exposureChangedAt sql.NullTime,
	lastExposureLevelStr sql.NullString,
	// Timestamps
	firstSeen, lastSeen, createdAt, updatedAt time.Time,
	// Lifecycle (migration 000165)
	lifecyclePausedUntil sql.NullTime,
	manualStatusOverride bool,
	// CIA impact rating (Scoping critical-asset register)
	impactConfidentiality, impactIntegrity, impactAvailability sql.NullString,
) (*asset.Asset, error) {
	parsedID, err := shared.IDFromString(idStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse id: %w", err)
	}

	var tenantID shared.ID
	if tenantIDStr.Valid {
		tenantID, _ = shared.IDFromString(tenantIDStr.String)
	}

	var parentID *shared.ID
	if parentIDStr.Valid {
		id, _ := shared.IDFromString(parentIDStr.String)
		parentID = &id
	}

	assetType, _ := asset.ParseAssetType(assetTypeStr)
	criticality, _ := asset.ParseCriticality(criticalityStr)
	status, _ := asset.ParseStatus(statusStr)
	scope, _ := asset.ParseScope(scopeStr)
	exposure, _ := asset.ParseExposure(exposureStr)
	parsedProvider := asset.ParseProvider(nullStringValue(provider))
	parsedSyncStatus := asset.ParseSyncStatus(nullStringValue(syncStatus))

	var properties map[string]any
	if len(propertiesBytes) > 0 {
		if err := json.Unmarshal(propertiesBytes, &properties); err != nil {
			properties = make(map[string]any)
		}
	}

	desc := ""
	if description.Valid {
		desc = description.String
	}

	var lastSynced *time.Time
	if lastSyncedAt.Valid {
		lastSynced = &lastSyncedAt.Time
	}

	var discovered *time.Time
	if discoveredAt.Valid {
		discovered = &discoveredAt.Time
	}

	// CTEM fields
	var regulatoryOwnerID *shared.ID
	if regulatoryOwnerIDStr.Valid {
		id, _ := shared.IDFromString(regulatoryOwnerIDStr.String)
		regulatoryOwnerID = &id
	}

	parsedDataClassification, _ := asset.ParseDataClassification(nullStringValue(dataClassification))

	var expChanged *time.Time
	if exposureChangedAt.Valid {
		expChanged = &exposureChangedAt.Time
	}

	lastExpLevel, _ := asset.ParseExposure(nullStringValue(lastExposureLevelStr))

	parsedImpactConfidentiality, _ := asset.ParseImpactRating(nullStringValue(impactConfidentiality))
	parsedImpactIntegrity, _ := asset.ParseImpactRating(nullStringValue(impactIntegrity))
	parsedImpactAvailability, _ := asset.ParseImpactRating(nullStringValue(impactAvailability))

	result := asset.Reconstitute(
		parsedID,
		tenantID,
		parentID,
		name,
		assetType,
		criticality,
		status,
		scope,
		exposure,
		riskScore,
		findingCount,
		desc,
		[]string(tags),
		properties,
		parsedProvider,
		nullStringValue(externalID),
		nullStringValue(classification),
		parsedSyncStatus,
		lastSynced,
		nullStringValue(syncError),
		nullStringValue(discoverySource),
		nullStringValue(discoveryTool),
		discovered,
		// CTEM fields
		[]string(complianceScope),
		parsedDataClassification,
		piiDataExposed,
		phiDataExposed,
		regulatoryOwnerID,
		isInternetAccessible,
		expChanged,
		lastExpLevel,
		// CIA impact rating (Scoping critical-asset register)
		parsedImpactConfidentiality,
		parsedImpactIntegrity,
		parsedImpactAvailability,
		// Timestamps
		firstSeen,
		lastSeen,
		createdAt,
		updatedAt,
	)

	if ownerRefStr.Valid {
		result.SetOwnerRef(ownerRefStr.String)
	}
	if subTypeStr != "" {
		result.SetSubType(subTypeStr)
	}

	// Restore lifecycle state via setter to avoid extending the
	// Reconstitute signature. Common case is both zero-valued, so
	// this is a no-op cost.
	var pausedUntil *time.Time
	if lifecyclePausedUntil.Valid {
		pausedUntil = &lifecyclePausedUntil.Time
	}
	result.RestoreLifecycleState(pausedUntil, manualStatusOverride)

	return result, nil
}

// appendInCIDRs adds the range condition of buildWhereClause for a filter
// that has a tenant, bound as $1 (its first condition): each range is bound
// as an inet, one address is the range of itself (as in the ip filter), and
// values that do not parse are skipped; none left matches nothing.
func appendInCIDRs(conditions []string, args []any, argIndex int, cidrs []string) ([]string, []any, int) {
	ranges := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			addr, aerr := netip.ParseAddr(strings.TrimSpace(c))
			if aerr != nil {
				continue
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		ranges = append(ranges, fmt.Sprintf("$%d::inet", argIndex))
		args = append(args, p.Masked().String())
		argIndex++
	}
	if len(ranges) == 0 {
		return append(conditions, "FALSE"), args, argIndex
	}
	return append(conditions, asset.AssetInRangesSQL("a.id", "$1::uuid", ranges...)), args, argIndex
}

func (r *AssetRepository) buildWhereClause(filter asset.Filter) (string, []any) {
	// A soft-deleted asset is invisible to every list, count and facet.
	conditions := []string{liveAssetSQL("a")}
	var args []any
	argIndex := 1

	// Tenant ID filter
	if filter.TenantID != nil && *filter.TenantID != "" {
		conditions = append(conditions, fmt.Sprintf("a.tenant_id = $%d", argIndex))
		args = append(args, *filter.TenantID)
		argIndex++
	}

	if filter.InScope {
		conditions = append(conditions, "NOT out_of_scope_hides(a.out_of_scope_kind)")
	}

	// Name filter (partial match)
	if filter.Name != nil && *filter.Name != "" {
		conditions = append(conditions, fmt.Sprintf("a.name ILIKE $%d", argIndex))
		args = append(args, wrapLikePattern(*filter.Name))
		argIndex++
	}

	// Asset types filter
	if len(filter.Types) > 0 {
		placeholders := make([]string, len(filter.Types))
		for i, t := range filter.Types {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, t.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("a.asset_type IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Lens filter (the asset_lens column the registry trigger keeps)
	if len(filter.Lenses) > 0 {
		lenses := make([]string, len(filter.Lenses))
		for i, l := range filter.Lenses {
			lenses[i] = string(l)
		}
		conditions = append(conditions, fmt.Sprintf("a.asset_lens = ANY($%d::text[])", argIndex))
		args = append(args, pq.Array(lenses))
		argIndex++
	}

	// Criticalities filter
	if len(filter.Criticalities) > 0 {
		placeholders := make([]string, len(filter.Criticalities))
		for i, c := range filter.Criticalities {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, c.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("a.criticality IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Statuses filter
	if len(filter.Statuses) > 0 {
		placeholders := make([]string, len(filter.Statuses))
		for i, s := range filter.Statuses {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, s.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("a.status IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Scopes filter
	if len(filter.Scopes) > 0 {
		placeholders := make([]string, len(filter.Scopes))
		for i, s := range filter.Scopes {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, s.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("a.scope IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Exposures filter
	if len(filter.Exposures) > 0 {
		placeholders := make([]string, len(filter.Exposures))
		for i, e := range filter.Exposures {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, e.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("a.exposure IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Tags filter. System tags (derived from program links) filter like
	// tags; a non-owner matches only the tags of programs not hidden from
	// them (RFC-065 §15.3), so neither including nor excluding a hidden
	// program's tag says anything about which assets it covers.
	var tagViewerArg string
	if filter.ProgramTagViewer != nil && (len(filter.Tags) > 0 || len(filter.ExcludeTags) > 0) {
		tagViewerArg = fmt.Sprintf("$%d::uuid", argIndex)
		args = append(args, filter.ProgramTagViewer.String())
		argIndex++
	}
	if len(filter.Tags) > 0 {
		arr := fmt.Sprintf("$%d::text[]", argIndex)
		args = append(args, pq.Array(filter.Tags))
		argIndex++
		// The overlap test uses the GIN indexes on tags and system_tags; for
		// "all" it is the index prefilter and the NOT EXISTS checks each tag.
		cond := assetHasAnyTagSQL(arr, tagViewerArg)
		if filter.TagsMatchAll {
			cond = fmt.Sprintf("(%s AND NOT EXISTS (SELECT 1 FROM unnest(%s) AS want(tag) WHERE NOT %s))",
				cond, arr, assetHasTagSQL("want.tag", tagViewerArg))
		}
		conditions = append(conditions, cond)
	}
	if len(filter.ExcludeTags) > 0 {
		arr := fmt.Sprintf("$%d::text[]", argIndex)
		args = append(args, pq.Array(filter.ExcludeTags))
		argIndex++
		conditions = append(conditions, fmt.Sprintf("NOT COALESCE(%s, FALSE)", assetHasAnyTagSQL(arr, tagViewerArg)))
	}

	// Full-text search across name, description, and aliases (RFC-001)
	if filter.Search != nil && *filter.Search != "" {
		searchPattern := wrapLikePattern(*filter.Search)
		conditions = append(conditions, fmt.Sprintf(
			"(a.name ILIKE $%d OR a.description ILIKE $%d OR a.properties->'aliases' ? $%d)",
			argIndex, argIndex+1, argIndex+2,
		))
		args = append(args, searchPattern, searchPattern, *filter.Search)
		argIndex += 3
		// An address finds the names that resolve or resolved to it
		// (research/531: shared provider addresses are recorded only on the
		// names), from the tenant's own set elements.
		// The tenant is bound, not correlated, so the subquery runs once
		// (a hashed subplan over idx_asset_set_elements_tenant_address)
		// instead of once per asset row.
		if addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(*filter.Search), "[]")); err == nil && addr.Zone() == "" &&
			filter.TenantID != nil && *filter.TenantID != "" {
			last := len(conditions) - 1
			conditions[last] = strings.TrimSuffix(conditions[last], ")") + fmt.Sprintf(
				" OR a.id IN (SELECT se.asset_id FROM asset_attribute_set_elements se WHERE se.tenant_id = $%d::uuid"+
					" AND se.attribute = 'ip_addresses' AND se.element = $%d))", argIndex, argIndex+1)
			args = append(args, *filter.TenantID, addr.Unmap().String())
			argIndex += 2
		}
	}

	// Risk score range filters
	if filter.MinRiskScore != nil {
		conditions = append(conditions, fmt.Sprintf("a.risk_score >= $%d", argIndex))
		args = append(args, *filter.MinRiskScore)
		argIndex++
	}

	if filter.MaxRiskScore != nil {
		conditions = append(conditions, fmt.Sprintf("a.risk_score <= $%d", argIndex))
		args = append(args, *filter.MaxRiskScore)
		argIndex++
	}

	// Has findings filter - use EXISTS subquery (finding_count is a computed JOIN alias, not a column).
	// Scoped to a.tenant_id as defense-in-depth: a finding's tenant should always
	// equal its asset's, but pinning it here means a stray cross-tenant finding
	// row (a data-integrity bug) can never flip this filter for someone else.
	if filter.HasFindings != nil {
		if *filter.HasFindings {
			conditions = append(conditions, "EXISTS (SELECT 1 FROM findings f WHERE f.asset_id = a.id AND f.tenant_id = a.tenant_id AND "+vulnerability.OpenStatusSQL("f.status")+" AND NOT f.branch_only)")
		} else {
			conditions = append(conditions, "NOT EXISTS (SELECT 1 FROM findings f WHERE f.asset_id = a.id AND f.tenant_id = a.tenant_id AND "+vulnerability.OpenStatusSQL("f.status")+" AND NOT f.branch_only)")
		}
	}

	if cond := assetFreshnessCondition(filter.Freshness); cond != "" {
		conditions = append(conditions, cond)
	}
	if cond := assetResolutionCondition(filter.Resolution); cond != "" {
		conditions = append(conditions, cond)
	}

	// Coverage ledger (the dashboard's Discovery stage counts with the same
	// predicate, so its figure equals this list).
	// coverage_cause (uncovered for that cause) is the dashboard's coverage
	// cause row, read with the same expression.
	if cond := CoverageCauseCondition(filter.CoverageCause, fmt.Sprintf("$%d", argIndex), fmt.Sprintf("$%d", argIndex+1)); cond != "" {
		conditions = append(conditions, cond)
		args = append(args, time.Now().Add(-asset.CoverageWindow).UTC(), filter.CoverageCause)
		argIndex += 2
	} else if cond := CoverageCondition(filter.Coverage, fmt.Sprintf("$%d", argIndex)); cond != "" {
		conditions = append(conditions, cond)
		args = append(args, time.Now().Add(-asset.CoverageWindow).UTC())
		argIndex++
	}

	// Technologies (RFC-112): assets using any of the named technologies,
	// and assets with a technology in any of the categories. Pinned to the
	// asset's tenant.
	if len(filter.Technologies) > 0 || filter.TechnologyVersion != nil {
		cond := `EXISTS (SELECT 1 FROM asset_technologies t WHERE t.tenant_id = a.tenant_id AND t.asset_id = a.id`
		if len(filter.Technologies) > 0 {
			cond += fmt.Sprintf(` AND t.name_key = ANY($%d::text[])`, argIndex)
			args = append(args, pq.Array(filter.Technologies))
			argIndex++
		}
		if filter.TechnologyVersion != nil {
			cond += fmt.Sprintf(` AND t.version = $%d`, argIndex)
			args = append(args, *filter.TechnologyVersion)
			argIndex++
		}
		conditions = append(conditions, cond+")")
	}
	if len(filter.TechnologyCategories) > 0 {
		conditions = append(conditions, fmt.Sprintf(`EXISTS (SELECT 1 FROM asset_technologies t
			WHERE t.tenant_id = a.tenant_id AND t.asset_id = a.id AND t.category = ANY($%d::text[]))`, argIndex))
		args = append(args, pq.Array(filter.TechnologyCategories))
		argIndex++
	}

	// Crown jewel filter: the is_crown_jewel column is the only source.
	if filter.IsCrownJewel != nil {
		conditions = append(conditions, fmt.Sprintf("a.is_crown_jewel = $%d", argIndex))
		args = append(args, *filter.IsCrownJewel)
		argIndex++
	}

	// Sub-type filter
	if filter.SubType != nil {
		conditions = append(conditions, fmt.Sprintf("a.sub_type = $%d", argIndex))
		args = append(args, *filter.SubType)
		argIndex++
	}

	// Providers filter.
	// The stats facet exposes NULL providers under the sentinel value
	// "unset" (via COALESCE(provider, 'unset')), so a selectable
	// "unset (N)" row can be clicked. Real rows store provider = NULL,
	// not the literal "unset", so we translate that sentinel (and an
	// empty string) back into `provider IS NULL` — otherwise clicking
	// the facet would send `provider IN ('unset')` and match zero rows.
	if len(filter.Providers) > 0 {
		placeholders := make([]string, 0, len(filter.Providers))
		includeNull := false
		for _, p := range filter.Providers {
			v := p.String()
			if v == providerUnsetSentinel || v == "" {
				includeNull = true
				continue
			}
			placeholders = append(placeholders, fmt.Sprintf("$%d", argIndex))
			args = append(args, v)
			argIndex++
		}
		parts := make([]string, 0, 2)
		if len(placeholders) > 0 {
			parts = append(parts, fmt.Sprintf("a.provider IN (%s)", strings.Join(placeholders, ", ")))
		}
		if includeNull {
			parts = append(parts, "a.provider IS NULL")
		}
		if len(parts) > 0 {
			conditions = append(conditions, "("+strings.Join(parts, " OR ")+")")
		}
	}

	// Sync statuses filter
	if len(filter.SyncStatuses) > 0 {
		placeholders := make([]string, len(filter.SyncStatuses))
		for i, s := range filter.SyncStatuses {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, s.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("a.sync_status IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Parent ID filter
	if filter.ParentID != nil && *filter.ParentID != "" {
		conditions = append(conditions, fmt.Sprintf("a.parent_id = $%d", argIndex))
		args = append(args, *filter.ParentID)
		argIndex++
	}

	// Properties filter — AND across keys, OR within values per key.
	if cond, propArgs := propertiesCondition(filter.PropertiesFilter, argIndex); cond != "" {
		conditions = append(conditions, cond)
		args = append(args, propArgs...)
		argIndex += len(propArgs)
	}

	// Batch lookup by id (the caller's tenant and data scope still apply).
	if len(filter.IDs) > 0 {
		placeholders := make([]string, len(filter.IDs))
		for i, id := range filter.IDs {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, id)
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("a.id IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Names equal to or below DNS names: exact, or ending in ".<name>".
	if len(filter.UnderDomains) > 0 {
		parts := make([]string, 0, len(filter.UnderDomains))
		for _, d := range filter.UnderDomains {
			parts = append(parts, fmt.Sprintf("(a.name = $%d OR a.name ILIKE $%d ESCAPE '\\')", argIndex, argIndex+1))
			args = append(args, d, "%."+escapeLikePattern(d))
			argIndex += 2
		}
		conditions = append(conditions, "("+strings.Join(parts, " OR ")+")")
	}

	// Domain conditions: the name itself, and with Subdomains every name
	// below it on a label boundary (".<name>" suffix), so evilexample.com
	// never matches example.com. The LIKE pattern is escaped.
	if len(filter.DomainNames) > 0 {
		parts := make([]string, 0, len(filter.DomainNames))
		for _, d := range filter.DomainNames {
			if d.Subdomains {
				parts = append(parts, fmt.Sprintf("(a.name = $%d OR a.name LIKE $%d ESCAPE '\\')", argIndex, argIndex+1))
				args = append(args, d.Name, "%."+escapeLikePattern(d.Name))
				argIndex += 2
				continue
			}
			parts = append(parts, fmt.Sprintf("a.name = $%d", argIndex))
			args = append(args, d.Name)
			argIndex++
		}
		conditions = append(conditions, "("+strings.Join(parts, " OR ")+")")
	}

	// Assets with their name or a recorded address inside these ranges: the
	// same condition as the assets ip filter and the findings asset_ip
	// filter (asset.AssetIDsInRangesSQL), so a smart group rule and the
	// list agree. A range that does not parse matches nothing, and so does a
	// filter without a tenant: the address lookup is per tenant ($1), and a
	// caller that names no tenant gets no assets by range (fail closed)
	// instead of a lookup correlated to every row of every tenant.
	if len(filter.InCIDRs) > 0 {
		if filter.TenantID == nil || *filter.TenantID == "" {
			conditions = append(conditions, "FALSE")
		} else {
			conditions, args, argIndex = appendInCIDRs(conditions, args, argIndex, filter.InCIDRs)
		}
	}

	// Assets added to a business unit. The rules of smart asset groups are the
	// reader: an asset a unit has only through a group does not match, or a
	// group linked to the unit its rule names would keep its own assets for
	// ever. The asset list (assetlist field business_unit) has them all.
	if len(filter.BusinessUnitIDs) > 0 {
		placeholders := make([]string, len(filter.BusinessUnitIDs))
		for i, id := range filter.BusinessUnitIDs {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, id)
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf(
			"EXISTS (SELECT 1 FROM business_unit_assets ba WHERE ba.asset_id = a.id AND ba.business_unit_id IN (%s))",
			strings.Join(placeholders, ", ")))
	}

	// Asset group membership. The group must be the asset's tenant's, so an
	// id of another tenant's group matches nothing.
	if len(filter.AssetGroupIDs) > 0 {
		conditions = append(conditions, fmt.Sprintf(
			`EXISTS (SELECT 1 FROM asset_group_members agm
				JOIN asset_groups fg ON fg.id = agm.asset_group_id AND fg.tenant_id = a.tenant_id
				WHERE agm.asset_id = a.id AND agm.asset_group_id::text = ANY($%d))`, argIndex))
		args = append(args, pq.Array(filter.AssetGroupIDs))
		argIndex++
	}

	// Owned by these users or groups (asset_owners has no tenant_id: the
	// owner is pinned to the asset's tenant, as the owner-presence filter
	// below does).
	if len(filter.OwnerIDs) > 0 {
		conditions = append(conditions, fmt.Sprintf(
			`EXISTS (SELECT 1 FROM asset_owners ao WHERE ao.asset_id = a.id AND (
				(ao.user_id::text = ANY($%d) AND ao.user_id IN (SELECT user_id FROM tenant_members WHERE tenant_id = a.tenant_id))
				OR (ao.group_id::text = ANY($%d) AND ao.group_id IN (SELECT id FROM groups WHERE tenant_id = a.tenant_id))))`,
			argIndex, argIndex))
		args = append(args, pq.Array(filter.OwnerIDs))
		argIndex++
	}

	// Owner-presence filter (asset_owners). Tenant-scoped through the principal,
	// mirroring AssetOwnershipLookupRepo — asset_owners has no tenant_id column.
	// Requires a tenant filter; skipped otherwise so it can never span tenants.
	if filter.HasOwner != nil && filter.TenantID != nil {
		tenantIdx := argIndex
		args = append(args, *filter.TenantID)
		argIndex++
		existsExpr := fmt.Sprintf(`EXISTS (SELECT 1 FROM asset_owners ao WHERE ao.asset_id = a.id
			AND (ao.group_id IS NULL OR ao.group_id IN (SELECT id FROM groups WHERE tenant_id = $%d))
			AND (ao.user_id IS NULL OR ao.user_id IN (SELECT user_id FROM tenant_members WHERE tenant_id = $%d)))`,
			tenantIdx, tenantIdx)
		if *filter.HasOwner {
			conditions = append(conditions, existsExpr)
		} else {
			conditions = append(conditions, "NOT "+existsExpr)
		}
	}

	// Attribution filter (RFC-036 §6.4). asset_attributions is a side table;
	// an asset with no row is a legacy asset, matched only when the filter
	// admits unrecorded assets. The join is pinned to the asset's tenant.
	if af := filter.Attribution; af != nil {
		cond, afArgs := attributionCond(af, argIndex)
		conditions = append(conditions, cond)
		args = append(args, afArgs...)
		argIndex += len(afArgs)
	}

	// Assets the scope join confirmed through one scope entry (RFC-054
	// §4.3): matches_scope_target evidence from it, pinned to the tenant.
	if filter.CoveredByScopeTarget != nil {
		conditions = append(conditions, fmt.Sprintf(
			"EXISTS (SELECT 1 FROM easm_evidence sje WHERE sje.asset_id = a.id AND sje.tenant_id = a.tenant_id AND sje.rule = 'matches_scope_target' AND sje.source = $%d)",
			argIndex))
		args = append(args, "scope_target:"+filter.CoveredByScopeTarget.String())
		argIndex++
	}

	// Triage filters (research/124, RFC-054 §15), each pinned to the
	// asset's tenant.
	if len(filter.ScopeStatuses) > 0 {
		conditions = append(conditions, fmt.Sprintf("%s = ANY($%d)", assetScopeStatusSQL("a"), argIndex))
		args = append(args, pq.Array(filter.ScopeStatuses))
		argIndex++
	}
	if len(filter.MonitoringStates) > 0 {
		conditions = append(conditions, fmt.Sprintf("%s = ANY($%d)",
			assetMonitoringStateSQL("a", fmt.Sprintf("$%d::boolean", argIndex+1)), argIndex))
		args = append(args, pq.Array(filter.MonitoringStates), filter.UnclassifiedScanned)
		argIndex += 2
	}
	if len(filter.LivenessStates) > 0 {
		// Pinned to the asset's tenant; an asset with no row is unknown.
		conditions = append(conditions, fmt.Sprintf(`COALESCE((SELECT lv.state FROM asset_liveness lv
			WHERE lv.tenant_id = a.tenant_id AND lv.asset_id = a.id), 'unknown') = ANY($%d)`, argIndex))
		args = append(args, pq.Array(filter.LivenessStates))
		argIndex++
	}
	if filter.Primary {
		// Constant SQL; every subquery is pinned to the asset's tenant.
		conditions = append(conditions, asset.PrimarySQL("a"))
	}
	if len(filter.DiscoveredBy) > 0 {
		conditions = append(conditions, fmt.Sprintf(
			"EXISTS (SELECT 1 FROM easm_evidence dbe WHERE dbe.asset_id = a.id AND dbe.tenant_id = a.tenant_id AND dbe.rule = ANY($%d))", argIndex))
		args = append(args, pq.Array(filter.DiscoveredBy))
		argIndex++
	}
	if len(filter.DiscoveryTechniques) > 0 {
		conditions = append(conditions, fmt.Sprintf(
			"EXISTS (SELECT 1 FROM easm_evidence dte WHERE dte.asset_id = a.id AND dte.tenant_id = a.tenant_id AND dte.technique = ANY($%d))", argIndex))
		args = append(args, pq.Array(filter.DiscoveryTechniques))
		argIndex++
	}
	// An asset without an attribution record counts as confidence 100.
	const confidenceSQL = "COALESCE((SELECT acf.confidence FROM asset_attributions acf WHERE acf.asset_id = a.id AND acf.tenant_id = a.tenant_id), 100)"
	if filter.MinConfidence != nil {
		conditions = append(conditions, fmt.Sprintf("%s >= $%d", confidenceSQL, argIndex))
		args = append(args, *filter.MinConfidence)
		argIndex++
	}
	if filter.MaxConfidence != nil {
		conditions = append(conditions, fmt.Sprintf("%s <= $%d", confidenceSQL, argIndex))
		args = append(args, *filter.MaxConfidence)
		argIndex++
	}

	// Bug-bounty program assets (RFC-065 §16.5).
	switch filter.ProgramAssets {
	case "only":
		if filter.ProgramTagViewer == nil {
			conditions = append(conditions, "'bug-bounty' = ANY(a.system_tags)")
		} else {
			// Every program link gives 'bug-bounty'; a non-owner counts only
			// the links of programs not hidden from them.
			conditions = append(conditions, visibleProgramLinkSQL("a.id", "a.tenant_id", fmt.Sprintf("$%d::uuid", argIndex), ""))
			args = append(args, filter.ProgramTagViewer.String())
			argIndex++
		}
	case "exclude":
		conditions = append(conditions, "NOT a.program_only")
	}

	// Data classification filter.
	if len(filter.DataClassifications) > 0 {
		placeholders := make([]string, len(filter.DataClassifications))
		for i, c := range filter.DataClassifications {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, c)
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("a.data_classification IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Control-plane dependency filter: the asset is the target of a control-plane edge.
	if filter.IsControlPlane != nil {
		existsExpr := "EXISTS (SELECT 1 FROM asset_relationships ar WHERE ar.target_asset_id = a.id AND ar.is_control_plane = true AND ar.tenant_id = a.tenant_id)"
		if *filter.IsControlPlane {
			conditions = append(conditions, existsExpr)
		} else {
			conditions = append(conditions, "NOT "+existsExpr)
		}
	}

	// Internet-facing filter (the one definition, asset.InternetFacingSQL).
	if filter.InternetFacing != nil {
		conditions = append(conditions, fmt.Sprintf("%s = $%d", asset.InternetFacingSQL("a"), argIndex))
		args = append(args, *filter.InternetFacing)
		argIndex++
	}

	// Environment filter.
	if len(filter.Environments) > 0 {
		placeholders := make([]string, len(filter.Environments))
		for i, e := range filter.Environments {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, e)
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("a.environment IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Freshness (last_seen) range filters.
	if filter.LastSeenAfter != nil {
		conditions = append(conditions, fmt.Sprintf("a.last_seen >= $%d", argIndex))
		args = append(args, *filter.LastSeenAfter)
		argIndex++
	}
	if filter.LastSeenBefore != nil {
		conditions = append(conditions, fmt.Sprintf("a.last_seen <= $%d", argIndex))
		args = append(args, *filter.LastSeenBefore)
		argIndex++
	}
	// Expiry range: the asset's expiry property (format expiry), read only
	// when it parses as a timestamp so a malformed value never fails the list.
	if filter.ExpiresAfter != nil {
		conditions = append(conditions, fmt.Sprintf("%s > $%d", expirySQL, argIndex))
		args = append(args, *filter.ExpiresAfter)
		argIndex++
	}
	if filter.ExpiresBefore != nil {
		conditions = append(conditions, fmt.Sprintf("%s < $%d", expirySQL, argIndex))
		args = append(args, *filter.ExpiresBefore)
		argIndex++
	}
	if filter.CreatedAfter != nil {
		conditions = append(conditions, fmt.Sprintf("a.created_at >= $%d", argIndex))
		args = append(args, *filter.CreatedAfter)
		argIndex++
	}
	if filter.CreatedBefore != nil {
		conditions = append(conditions, fmt.Sprintf("a.created_at <= $%d", argIndex))
		args = append(args, *filter.CreatedBefore)
		argIndex++
	}
	if filter.ExposureChangedOrCreatedAfter != nil {
		conditions = append(conditions, fmt.Sprintf("(a.created_at >= $%d OR a.exposure_changed_at >= $%d)", argIndex, argIndex))
		args = append(args, *filter.ExposureChangedOrCreatedAfter)
		argIndex++
	}

	// Layer 2: Data Scope - only the user's in-scope assets (a user scope
	// without a tenant matches nothing).
	tenantForScope := ""
	if filter.TenantID != nil {
		tenantForScope = *filter.TenantID
	}
	if cond, scopeArgs := dataScopeCondition(filter.AccessScope(), tenantForScope, argIndex); cond != "" {
		conditions = append(conditions, cond)
		args = append(args, scopeArgs...)
	}

	return strings.Join(conditions, " AND "), args
}

// dataScopeCondition is the Layer-2 data-scope predicate on assets aliased
// `a`, shared by the list, the aggregate stats and the property facets so the
// counts a user sees never include an asset the list would hide from them.
// argIndex is the first free $N placeholder; the returned args fill it and the
// next one. It returns "" when the scope restricts nothing.
//
// Always fail closed: a user with no rows in user_accessible_assets sees no
// asset (there is no "no rows means everything" mode).
func dataScopeCondition(access asset.AccessScope, tenantID string, argIndex int) (string, []any) {
	if access.DataScopeUserID == nil {
		return "", nil
	}
	if tenantID == "" {
		// A user scope without a tenant cannot be matched: admit nothing.
		return "FALSE", nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return "FALSE", nil
	}
	return dataScopeCondAt("a.id", &shared.DataScope{TenantID: tid, UserID: *access.DataScopeUserID,
		Unrestricted: access.DataScopeUnrestricted}, argIndex)
}

// =============================================================================
// Batch Operations
// =============================================================================

// GetByNames retrieves multiple assets by their names within a tenant.
// Returns a map of name -> Asset for found assets.
func (r *AssetRepository) GetByNames(ctx context.Context, tenantID shared.ID, names []string) (map[string]*asset.Asset, error) {
	if len(names) == 0 {
		return make(map[string]*asset.Asset), nil
	}

	// Build query with ANY for efficient lookup
	query := r.selectQuery(ctx) + " WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.name = ANY($2)"

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), pq.Array(names))
	if err != nil {
		return nil, fmt.Errorf("failed to query assets by names: %w", err)
	}
	defer rows.Close()

	result := make(map[string]*asset.Asset)
	for rows.Next() {
		a, err := r.scanAssetFromRows(rows)
		if err != nil {
			return nil, err
		}
		result[a.Name()] = a
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate assets: %w", err)
	}

	return result, nil
}

// UpsertBatch creates or updates multiple assets in a single operation.
// Uses PostgreSQL ON CONFLICT for atomic upsert behavior.
// Conflict is detected on (tenant_id, name) unique constraint.
//
// An asset that already exists under another name (ingest matched it by IP
// and renamed it in memory) is renamed by id first, in the same transaction,
// so the insert below meets it on its new name. See renameExistingTx.
func (r *AssetRepository) UpsertBatch(ctx context.Context, assets []*asset.Asset) (created int, updated int, persistedIDs map[string]shared.ID, err error) {
	if len(assets) == 0 {
		return 0, 0, map[string]shared.ID{}, nil
	}
	// The asset limit refuses the new assets over it, in the order they came;
	// assets that already exist count nothing and are always updated.
	assets, over, err := r.splitOverAssetLimit(ctx, assets)
	if err != nil {
		return 0, 0, nil, err
	}
	if over != nil {
		// The caller gets what was stored together with what was not.
		defer func() {
			if err == nil {
				err = over
			}
		}()
		if len(assets) == 0 {
			return 0, 0, map[string]shared.ID{}, nil
		}
	}

	// Fast path: one multi-row INSERT for the whole batch (one round-trip
	// instead of one per asset — discovery reports can carry tens of thousands
	// of assets). Falls back to the per-row path on any error, which also
	// covers the case where the batch contains two assets with the same
	// (tenant_id, name) — ON CONFLICT cannot update a row twice in one
	// statement.
	//
	// The rows are written in (tenant, name) order, so concurrent uploads of
	// overlapping assets lock them in one order and queue instead of
	// deadlocking. A deadlock or serialization failure that still happens
	// runs the transaction again; it never drops to the per-row path, which
	// would meet the same conflict one row at a time.
	sorted := sortedAssetsForWrite(assets)
	err = retryWriteConflict(ctx, func() error {
		var txErr error
		created, updated, persistedIDs, txErr = r.upsertBatchMultiRow(ctx, sorted)
		return txErr
	})
	if isWriteConflict(err) {
		return 0, 0, nil, err
	}
	if err != nil {
		return r.upsertBatchPerRow(ctx, sorted)
	}
	return created, updated, persistedIDs, nil
}

// sortedAssetsForWrite returns the assets in (tenant, name) order, the
// order every batched asset write locks rows in. The caller's slice is not
// reordered.
func sortedAssetsForWrite(assets []*asset.Asset) []*asset.Asset {
	out := append([]*asset.Asset(nil), assets...)
	sort.SliceStable(out, func(i, j int) bool {
		ti, tj := out[i].TenantID().String(), out[j].TenantID().String()
		if ti != tj {
			return ti < tj
		}
		return out[i].Name() < out[j].Name()
	})
	return out
}

// splitOverAssetLimit returns the assets of a batch that may be stored and,
// when some may not, the refusal naming them. Only assets that do not exist
// yet (by id or by (tenant_id, name), the upsert's keys) count; the first ones
// are admitted up to the room left. A batch of known assets never asks for the
// limit, and an unlimited organization's usage is not counted. A limit that
// cannot be read refuses the whole batch with the limit error, so that the
// caller runs it again (fail-closed).
func (r *AssetRepository) splitOverAssetLimit(ctx context.Context, assets []*asset.Asset) ([]*asset.Asset, *asset.OverLimitError, error) {
	if r.limits == nil {
		return assets, nil, nil
	}
	byTenant := map[shared.ID][]*asset.Asset{}
	for _, a := range assets {
		byTenant[a.TenantID()] = append(byTenant[a.TenantID()], a)
	}
	refused := map[*asset.Asset]bool{}
	var over *asset.OverLimitError
	for tenantID, batch := range byTenant {
		fresh, err := r.newAssetNames(ctx, tenantID, batch)
		if err != nil {
			return nil, nil, err
		}
		if len(fresh) == 0 {
			continue // updates only: never a limit question
		}
		room, err := r.headroom(ctx, tenantID, limits.Assets)
		if err != nil {
			return nil, nil, err
		}
		if room == limits.Unlimited || len(fresh) <= room {
			continue
		}
		if over == nil {
			over = &asset.OverLimitError{Names: map[string]bool{}}
		}
		admitted := map[string]bool{}
		for _, a := range batch {
			switch name := a.Name(); {
			case !fresh[name] || admitted[name]:
			case len(admitted) < room:
				admitted[name] = true
			default:
				refused[a] = true
				over.Names[name] = true
			}
		}
		over.Limit = &limits.ErrLimitReached{Key: limits.Assets}
		r.recordRefusals(limits.Assets, len(fresh)-len(admitted))
	}
	if over == nil {
		return assets, nil, nil
	}
	kept := make([]*asset.Asset, 0, len(assets)-len(refused))
	for _, a := range assets {
		if !refused[a] {
			kept = append(kept, a)
		}
	}
	return kept, over, nil
}

// newAssetNames returns the names of batch the organization has no asset for,
// by name or by id.
func (r *AssetRepository) newAssetNames(ctx context.Context, tenantID shared.ID, batch []*asset.Asset) (map[string]bool, error) {
	names := make([]string, 0, len(batch))
	ids := make([]string, 0, len(batch))
	for _, a := range batch {
		names = append(names, a.Name())
		ids = append(ids, a.ID().String())
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT b.name
		  FROM unnest($2::text[], $3::uuid[]) AS b(name, id)
		 WHERE NOT EXISTS (
		       SELECT 1 FROM assets a
		        WHERE a.tenant_id = $1 AND (a.name = b.name OR a.id = b.id))`,
		tenantID.String(), pq.Array(names), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("count new assets: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan new asset: %w", err)
		}
		out[name] = true
	}
	return out, rows.Err()
}

// assetUpsertColumnCount is the number of columns in the assets upsert. It MUST
// stay in sync with assetUpsertColumnsSQL and assetUpsertArgs.
const assetUpsertColumnCount = 37

// assetUpsertColumnsSQL is the INSERT INTO assets (...) column header.
//
// The sub_type + CTEM block (is_internet_accessible, exposure_changed_at,
// compliance_scope, data_classification, pii/phi_data_exposed) were previously
// omitted here, so discovery-ingested assets lost their sub-type and all
// scanner-provided business-context/exposure signals — even though the single
// Create/Update path persisted them. That silently starved the prioritization
// engine and broke sub_type faceting. They are first-class here now.
func assetUpsertColumnsSQL() string {
	return `
		INSERT INTO assets (
			id, tenant_id, parent_id, owner_ref, name, asset_type, sub_type, criticality, status,
			scope, exposure, risk_score,
			description, tags, properties,
			provider, external_id, classification, sync_status, last_synced_at, sync_error,
			discovery_source, discovery_tool, discovered_at,
			is_internet_accessible, exposure_changed_at,
			compliance_scope, data_classification, pii_data_exposed, phi_data_exposed,
			impact_confidentiality, impact_integrity, impact_availability,
			first_seen, last_seen, created_at, updated_at
		)`
}

// assetUpsertConflictSQL is the shared ON CONFLICT clause (with RETURNING used
// to distinguish inserts from updates via the xmax system column).
func assetUpsertConflictSQL() string {
	return `
		ON CONFLICT (tenant_id, name) DO UPDATE SET
			tags = (
				SELECT array_agg(DISTINCT t)
				FROM unnest(assets.tags || EXCLUDED.tags) AS t
			),
			-- Freshness-aware merge: newer data wins, stale data only fills gaps
			properties = CASE
				WHEN EXCLUDED.last_seen >= COALESCE(assets.last_seen, '1970-01-01'::timestamptz)
				THEN merge_jsonb_deep(assets.properties, EXCLUDED.properties)
				ELSE merge_jsonb_deep(EXCLUDED.properties, assets.properties)
			END,
			last_seen = GREATEST(assets.last_seen, EXCLUDED.last_seen),
			-- A re-observed stale asset is active again (Asset.MarkSeen set
			-- it; this clause used to drop it while history said
			-- "recovered"). Inactive (a closed port, a person's decision)
			-- and a manual status are left to their own paths.
			status = CASE
				WHEN assets.status = 'stale' AND EXCLUDED.status = 'active' AND NOT assets.manual_status_override
				THEN 'active' ELSE assets.status
			END,
			updated_at = NOW(),
			discovery_source = COALESCE(assets.discovery_source, EXCLUDED.discovery_source),
			discovery_tool = COALESCE(assets.discovery_tool, EXCLUDED.discovery_tool),
			discovered_at = COALESCE(assets.discovered_at, EXCLUDED.discovered_at),
			-- owner_ref: fill gap only (never clear an operator-set owner),
			-- mirroring the single-asset ingest update path.
			owner_ref = COALESCE(assets.owner_ref, EXCLUDED.owner_ref),
			-- sub_type + CTEM signals: fill gaps and let a scanner escalate
			-- exposure/PII/PHI (sticky-true), union compliance frameworks. Never
			-- clears an established value.
			sub_type = COALESCE(assets.sub_type, EXCLUDED.sub_type),
			data_classification = COALESCE(assets.data_classification, EXCLUDED.data_classification),
			-- CIA impact rating: fill gap only, never clear an operator-set rating.
			impact_confidentiality = COALESCE(assets.impact_confidentiality, EXCLUDED.impact_confidentiality),
			impact_integrity = COALESCE(assets.impact_integrity, EXCLUDED.impact_integrity),
			impact_availability = COALESCE(assets.impact_availability, EXCLUDED.impact_availability),
			is_internet_accessible = assets.is_internet_accessible OR EXCLUDED.is_internet_accessible,
			-- exposure: fill the gap only. Ingest infers/receives an exposure
			-- for a re-scanned asset still at 'unknown' (and records the
			-- transition in asset_state_history); without this the inference
			-- was computed and then dropped here. A known exposure (e.g. one an
			-- operator set) is never overridden by a scan.
			exposure = CASE WHEN assets.exposure = 'unknown' THEN EXCLUDED.exposure ELSE assets.exposure END,
			pii_data_exposed = assets.pii_data_exposed OR EXCLUDED.pii_data_exposed,
			phi_data_exposed = assets.phi_data_exposed OR EXCLUDED.phi_data_exposed,
			compliance_scope = (
				SELECT array_agg(DISTINCT cs)
				FROM unnest(assets.compliance_scope || EXCLUDED.compliance_scope) AS cs
			)
		RETURNING id, name, (xmax = 0) AS inserted`
}

// assetValuesPlaceholders builds the VALUES tuples for rowCount rows with
// contiguous placeholder numbering, e.g. "($1,...,$27),($28,...,$54)".
func assetValuesPlaceholders(rowCount int) string {
	var b strings.Builder
	n := 0
	for row := 0; row < rowCount; row++ {
		if row > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('(')
		for col := 0; col < assetUpsertColumnCount; col++ {
			if col > 0 {
				b.WriteByte(',')
			}
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
		}
		b.WriteByte(')')
	}
	return b.String()
}

// assetUpsertArgs returns the ordered argument list for a single assets upsert
// row. Shared by the multi-row and per-row paths so column order has one
// source of truth.
func assetUpsertArgs(a *asset.Asset) ([]any, error) {
	properties, err := json.Marshal(a.Properties())
	if err != nil {
		return nil, fmt.Errorf("failed to marshal properties: %w", err)
	}
	return []any{
		a.ID().String(),
		nullIDValue(a.TenantID()),
		nullIDPtr(a.ParentID()),
		nullString(a.OwnerRef()),
		a.Name(),
		a.Type().String(),
		nullString(a.SubType()),
		a.Criticality().String(),
		a.Status().String(),
		a.Scope().String(),
		a.Exposure().String(),
		a.RiskScore(),
		a.Description(),
		pq.Array(a.Tags()),
		properties,
		a.Provider().String(),
		nullString(a.ExternalID()),
		nullString(a.Classification()),
		a.SyncStatus().String(),
		nullTime(a.LastSyncedAt()),
		nullString(a.SyncError()),
		nullString(a.DiscoverySource()),
		nullString(a.DiscoveryTool()),
		nullTime(a.DiscoveredAt()),
		a.IsInternetAccessible(),
		nullTime(a.ExposureChangedAt()),
		pq.Array(a.ComplianceScope()),
		nullString(string(a.DataClassification())),
		a.PIIDataExposed(),
		a.PHIDataExposed(),
		nullString(string(a.ImpactConfidentiality())),
		nullString(string(a.ImpactIntegrity())),
		nullString(string(a.ImpactAvailability())),
		a.FirstSeen(),
		a.LastSeen(),
		a.CreatedAt(),
		a.UpdatedAt(),
	}, nil
}

// ensureRepositoryExtensions inserts the asset_repositories rows required by the
// repository_branches FK for any repository-type assets in the batch. Idempotent
// (ON CONFLICT DO NOTHING). Runs in the same tx as the asset upsert.
//
// The row is keyed by the id the upsert stored (persistedIDs, name -> id from
// its RETURNING), never by the in-memory a.ID(): when two uploads create the
// same new repository at once, the one that loses the insert race keeps the
// winner's row, and its own fresh id names no asset. Using it failed the
// foreign key and rolled back every asset and finding of that upload.
func (r *AssetRepository) ensureRepositoryExtensions(ctx context.Context, tx *sql.Tx, assets []*asset.Asset, persistedIDs map[string]shared.ID) error {
	for _, a := range assets {
		if !a.Type().IsRepository() {
			continue
		}
		id, ok := persistedIDs[a.Name()]
		if !ok || id.IsZero() {
			// The upsert did not store this row (refused); nothing to extend.
			continue
		}
		const repoQuery = `
			INSERT INTO asset_repositories (asset_id, full_name, default_branch, visibility)
			VALUES ($1, $2, 'main', 'private')
			ON CONFLICT (asset_id) DO NOTHING
		`
		if _, err := tx.ExecContext(ctx, repoQuery, id.String(), a.Name()); err != nil {
			return fmt.Errorf("failed to ensure repository extension for %s: %w", a.Name(), err)
		}
	}
	return nil
}

// assetRenameByIDSQL renames existing rows by id. The upsert's conflict target
// is (tenant_id, name), so a row whose name changed is otherwise invisible to
// it: the insert carries the row's own id under the new name and fails on
// assets_pkey, which rolled back the whole batch (every other asset in the
// report, and the findings that referenced them).
//
// A rename whose new name another asset already holds is skipped; the insert
// then merges into that asset, exactly as a name match would.
//
// The former name goes to the state history in the same statement.
const assetRenameByIDSQL = `
	WITH old AS (
		SELECT a.id, a.tenant_id, a.name AS old_name, v.name AS new_name, v.source, v.reason
		FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::text[]) AS v(id, tenant_id, name, source, reason)
		JOIN assets a ON a.id = v.id AND a.tenant_id = v.tenant_id
		WHERE a.deleted_at IS NULL
		  AND a.name <> v.name
		  AND NOT EXISTS (
			SELECT 1 FROM assets o
			WHERE o.tenant_id = v.tenant_id AND o.name = v.name AND o.id <> v.id
		  )
		FOR NO KEY UPDATE OF a
	), done AS (
		UPDATE assets a
		SET name = old.new_name, updated_at = NOW()
		FROM old
		WHERE a.id = old.id AND a.tenant_id = old.tenant_id
		RETURNING a.id
	)
	INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source, reason)
	SELECT old.tenant_id, old.id, 'renamed', 'name', old.old_name, old.new_name, old.source, NULLIF(old.reason, '')
	FROM old JOIN done ON done.id = old.id`

// renameTakenSQL writes the former names of assets whose new name another
// asset holds to the history of that asset, which the report was stored in.
const renameTakenSQL = `
	INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source, reason)
	SELECT a.tenant_id, a.id, 'renamed', 'name', v.old_name, v.new_name, v.source, NULLIF(v.reason, '')
	FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::text[], $6::text[]) AS v(tenant_id, id, old_name, new_name, source, reason)
	JOIN assets a ON a.tenant_id = v.tenant_id AND a.id = v.id`

// renameCandidates returns the id, tenant and name arrays for the rename
// statement. Names that occur more than once in the batch are left out: two
// rows cannot both take one name, and the multi-row insert already falls back
// to the per-row path for such a batch.
func renameCandidates(assets []*asset.Asset) (ids, tenants, names, sources, reasons []string) {
	count := make(map[string]int, len(assets))
	for _, a := range assets {
		count[a.TenantID().String()+"\x00"+a.Name()]++
	}
	for _, a := range assets {
		if a.TenantID().IsZero() || count[a.TenantID().String()+"\x00"+a.Name()] > 1 {
			continue
		}
		ids = append(ids, a.ID().String())
		tenants = append(tenants, a.TenantID().String())
		names = append(names, a.Name())
		_, source, reason := a.Renamed()
		sources = append(sources, string(source))
		reasons = append(reasons, reason)
	}
	return ids, tenants, names, sources, reasons
}

// renameExistingTx applies renames of existing assets inside the upsert's
// transaction. Rows that do not exist yet, or whose name is unchanged, are
// not touched.
func (r *AssetRepository) renameExistingTx(ctx context.Context, tx *sql.Tx, assets []*asset.Asset) error {
	ids, tenants, names, sources, reasons := renameCandidates(assets)
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, assetRenameByIDSQL, pq.Array(ids), pq.Array(tenants), pq.Array(names),
		pq.Array(sources), pq.Array(reasons)); err != nil {
		return fmt.Errorf("failed to rename existing assets: %w", err)
	}
	return nil
}

// recordTakenRenames keeps the former name of a renamed asset whose new name
// belongs to another asset (persisted: name to the id that holds it).
func recordTakenRenames(ctx context.Context, tx *sql.Tx, assets []*asset.Asset, persisted map[string]shared.ID) error {
	var tenants, ids, olds, names, sources, reasons []string
	for _, a := range assets {
		from, source, reason := a.Renamed()
		id, ok := persisted[a.Name()]
		if from == "" || from == a.Name() || !ok || id.Equals(a.ID()) {
			continue
		}
		tenants, ids = append(tenants, a.TenantID().String()), append(ids, id.String())
		olds, names = append(olds, from), append(names, a.Name())
		sources, reasons = append(sources, string(source)), append(reasons, reason)
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, renameTakenSQL, pq.Array(tenants), pq.Array(ids), pq.Array(olds), pq.Array(names),
		pq.Array(sources), pq.Array(reasons)); err != nil {
		return fmt.Errorf("failed to record former asset names: %w", err)
	}
	return nil
}

// upsertBatchMultiRow upserts the whole batch in one transaction, one
// multi-row INSERT per chunk that fits in a statement.
func (r *AssetRepository) upsertBatchMultiRow(ctx context.Context, assets []*asset.Asset) (created int, updated int, persistedIDs map[string]shared.ID, err error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err := setLocalStatementTimeout(ctx, tx, timeoutBatch); err != nil {
		return 0, 0, nil, err
	}

	if renameErr := r.renameExistingTx(ctx, tx, assets); renameErr != nil {
		return 0, 0, nil, renameErr
	}

	// One statement per chunk, all in this transaction: 37 parameters per
	// asset stop fitting in one statement at 1772 assets.
	persistedIDs = make(map[string]shared.ID, len(assets))
	err = forEachStatementChunk(len(assets), assetUpsertColumnCount, 0, 0, func(start, end int) error {
		c, u, chunkErr := upsertAssetChunkTx(ctx, tx, assets[start:end], persistedIDs)
		created += c
		updated += u
		return chunkErr
	})
	if err != nil {
		return 0, 0, nil, err
	}

	if err := recordTakenRenames(ctx, tx, assets, persistedIDs); err != nil {
		return 0, 0, nil, err
	}
	if err := r.ensureRepositoryExtensions(ctx, tx, assets, persistedIDs); err != nil {
		return 0, 0, nil, err
	}

	if err = tx.Commit(); err != nil {
		return 0, 0, nil, fmt.Errorf("failed to commit transaction: %w", err)
	}
	return created, updated, persistedIDs, nil
}

// isRowDataError reports whether Postgres refused a row because of the row's
// own values: SQLSTATE class 22 (data exception) or 23 (integrity constraint
// violation). Retrying such a row cannot succeed; skipping it loses only it.
func isRowDataError(err error) bool {
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) {
		return false
	}
	class := pqErr.Code.Class()
	return class == "22" || class == "23"
}

// upsertAssetChunkTx runs the multi-row upsert for one chunk that fits in a
// statement and records the id each row holds in persistedIDs.
func upsertAssetChunkTx(ctx context.Context, tx *sql.Tx, chunk []*asset.Asset, persistedIDs map[string]shared.ID) (created, updated int, err error) {
	args := make([]any, 0, len(chunk)*assetUpsertColumnCount)
	for _, a := range chunk {
		rowArgs, argErr := assetUpsertArgs(a)
		if argErr != nil {
			return 0, 0, argErr
		}
		args = append(args, rowArgs...)
	}
	query := assetUpsertColumnsSQL() + "\nVALUES " + assetValuesPlaceholders(len(chunk)) + "\n" + assetUpsertConflictSQL()
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to batch upsert assets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var idStr, name string
		var inserted bool
		if err := rows.Scan(&idStr, &name, &inserted); err != nil {
			return 0, 0, fmt.Errorf("failed to scan upsert result: %w", err)
		}
		if id, idErr := shared.IDFromString(idStr); idErr == nil {
			persistedIDs[name] = id
		}
		if inserted {
			created++
		} else {
			updated++
		}
	}
	if err := rows.Err(); err != nil {
		return 0, 0, fmt.Errorf("error iterating upsert results: %w", err)
	}
	return created, updated, nil
}

// upsertBatchPerRow is the fallback: upsert each asset individually so a chunk
// with intra-batch duplicate names (or one bad row) still makes progress.
//
// Each row runs under a savepoint. A row the database refuses for its own
// data (SQLSTATE class 22 data exception, e.g. a value too long for its
// column, or class 23 constraint violation) is rolled back alone and left out
// of persistedIDs; the caller reports it as that asset's error. Before, the
// first such row aborted the transaction and the whole report lost its
// assets. Any other error (connection, cancellation, ...) still fails the
// batch so the report is retried.
func (r *AssetRepository) upsertBatchPerRow(ctx context.Context, assets []*asset.Asset) (created int, updated int, persistedIDs map[string]shared.ID, err error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err := setLocalStatementTimeout(ctx, tx, timeoutBatch); err != nil {
		return 0, 0, nil, err
	}

	if renameErr := r.renameExistingTx(ctx, tx, assets); renameErr != nil {
		return 0, 0, nil, renameErr
	}

	stmt, err := tx.PrepareContext(ctx, assetUpsertColumnsSQL()+"\nVALUES "+assetValuesPlaceholders(1)+"\n"+assetUpsertConflictSQL())
	if err != nil {
		return 0, 0, nil, fmt.Errorf("failed to prepare statement: %w", err)
	}
	defer stmt.Close()

	persistedIDs = make(map[string]shared.ID, len(assets))
	stored := make([]*asset.Asset, 0, len(assets))
	for _, a := range assets {
		rowArgs, argErr := assetUpsertArgs(a)
		if argErr != nil {
			return created, updated, nil, argErr
		}

		if _, err = tx.ExecContext(ctx, "SAVEPOINT asset_row"); err != nil {
			return created, updated, nil, fmt.Errorf("failed to set savepoint: %w", err)
		}
		var idStr, name string
		var inserted bool
		if rowErr := stmt.QueryRowContext(ctx, rowArgs...).Scan(&idStr, &name, &inserted); rowErr != nil {
			if !isRowDataError(rowErr) {
				err = fmt.Errorf("failed to upsert asset %s: %w", a.Name(), rowErr)
				return created, updated, nil, err
			}
			if _, err = tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT asset_row"); err != nil {
				return created, updated, nil, fmt.Errorf("failed to roll back refused asset: %w", err)
			}
			continue
		}
		if _, err = tx.ExecContext(ctx, "RELEASE SAVEPOINT asset_row"); err != nil {
			return created, updated, nil, fmt.Errorf("failed to release savepoint: %w", err)
		}
		stored = append(stored, a)
		if id, idErr := shared.IDFromString(idStr); idErr == nil {
			persistedIDs[name] = id
		}
		if inserted {
			created++
		} else {
			updated++
		}
	}

	if err := recordTakenRenames(ctx, tx, stored, persistedIDs); err != nil {
		return created, updated, nil, err
	}
	if err := r.ensureRepositoryExtensions(ctx, tx, stored, persistedIDs); err != nil {
		return created, updated, nil, err
	}

	if err = tx.Commit(); err != nil {
		return created, updated, nil, fmt.Errorf("failed to commit transaction: %w", err)
	}

	return created, updated, persistedIDs, nil
}

func assetHasAnyTagSQL(arr, viewerArg string) string { return assetlist.HasAnyTagSQL(arr, viewerArg) }

func assetHasTagSQL(tag, viewerArg string) string { return assetlist.HasTagSQL(tag, viewerArg) }

// ListDistinctTags returns the tags of the assets of a tenant that access
// admits, most used first (ties by name), and, with q.IncludeSystem, the
// system tags the caller may see. Prefix and search narrow both lists.
func (r *AssetRepository) ListDistinctTags(ctx context.Context, tenantID shared.ID, access asset.AccessScope, q asset.TagListQuery) (asset.TagList, error) {
	out := asset.TagList{Tags: []string{}}
	tags, err := r.countedTags(ctx, tenantID, access, q, "a.tags")
	if err != nil {
		return out, fmt.Errorf("failed to list distinct tags: %w", err)
	}
	out.Tags = tags
	if !q.IncludeSystem {
		return out, nil
	}
	sys, err := r.countedTags(ctx, tenantID, access, q, "a.system_tags")
	if err != nil {
		return out, fmt.Errorf("failed to list system tags: %w", err)
	}
	out.SystemTags = sys
	return out, nil
}

// countedTags lists the values of the array column col over the tenant's
// assets that access admits, most used first. For the system tags with a
// q.ProgramTagViewer, only those of programs not hidden from that user.
func (r *AssetRepository) countedTags(ctx context.Context, tenantID shared.ID, access asset.AccessScope, q asset.TagListQuery, col string) ([]string, error) {
	query := `SELECT tag FROM assets a CROSS JOIN LATERAL unnest(` + col + `) AS tag WHERE a.deleted_at IS NULL AND a.tenant_id = $1`
	args := []any{tenantID.String()}
	argIdx := 2

	// Layer 2 data scope: the tags of assets the caller may not list
	// (out of scope, or a private program asset hidden from them) are not
	// suggested either.
	if cond, scopeArgs := dataScopeCondition(access, tenantID.String(), argIdx); cond != "" {
		query += " AND " + cond
		args = append(args, scopeArgs...)
		argIdx += len(scopeArgs)
	}
	if len(q.Types) > 0 {
		query += fmt.Sprintf(` AND a.asset_type = ANY($%d)`, argIdx)
		args = append(args, pq.Array(q.Types))
		argIdx++
	}
	if q.Prefix != "" {
		query += fmt.Sprintf(` AND tag ILIKE $%d`, argIdx)
		args = append(args, escapeLikePattern(q.Prefix)+"%")
		argIdx++
	}
	if q.Search != "" {
		query += fmt.Sprintf(` AND tag ILIKE $%d`, argIdx)
		args = append(args, wrapLikePattern(q.Search))
		argIdx++
	}
	if col == "a.system_tags" && q.ProgramTagViewer != nil {
		query += " AND " + visibleProgramLinkSQL("a.id", "a.tenant_id", fmt.Sprintf("$%d::uuid", argIdx), "AND t = tag")
		args = append(args, q.ProgramTagViewer.String())
	}
	limit := q.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	query += fmt.Sprintf(` GROUP BY tag ORDER BY count(*) DESC, tag LIMIT %d`, limit)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tags := make([]string, 0)
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, err
		}
		tags = append(tags, tag)
	}
	return tags, rows.Err()
}

// BatchUpdateRiskScores stores the risk_score of several assets of one tenant
// in a single query and stamps risk_scored_at. A row whose score did not
// change and that was scored before is left alone, so a periodic rescore does
// not touch every asset's updated_at.
func (r *AssetRepository) BatchUpdateRiskScores(ctx context.Context, tenantID shared.ID, assets []*asset.Asset) error {
	if len(assets) == 0 {
		return nil
	}

	query := `
		UPDATE assets SET risk_score = data.score, risk_scored_at = NOW()
		FROM (SELECT unnest($1::uuid[]) AS id, unnest($2::int[]) AS score) AS data
		WHERE assets.id = data.id AND assets.tenant_id = $3
		  AND (assets.risk_score IS DISTINCT FROM data.score OR assets.risk_scored_at IS NULL)
	`

	ids := make([]string, 0, len(assets))
	scores := make([]int, 0, len(assets))
	for _, a := range assets {
		ids = append(ids, a.ID().String())
		scores = append(scores, a.RiskScore())
	}

	_, err := r.db.ExecContext(ctx, query, pq.Array(ids), pq.Array(scores), tenantID.String())
	if err != nil {
		return fmt.Errorf("failed to batch update risk scores: %w", err)
	}

	return nil
}

// BulkUpdateStatus atomically updates the status of multiple assets in a single SQL statement.
func (r *AssetRepository) BulkUpdateStatus(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID, status asset.Status) (int64, error) {
	if len(assetIDs) == 0 {
		return 0, nil
	}

	ids := make([]string, 0, len(assetIDs))
	for _, id := range assetIDs {
		ids = append(ids, id.String())
	}

	query := `
		UPDATE assets
		SET status = $1, updated_at = NOW()
		WHERE tenant_id = $2 AND id = ANY($3::uuid[]) AND deleted_at IS NULL
	`

	result, err := r.db.ExecContext(ctx, query, status.String(), tenantID.String(), pq.Array(ids))
	if err != nil {
		return 0, fmt.Errorf("bulk update status: %w", err)
	}

	return result.RowsAffected()
}

// attributionCond is the SQL predicate for an attribution filter on alias "a"
// (RFC-036 §6.4) with its bind args, numbered from argIndex. An asset with no
// attribution row is a legacy asset, matched only when the filter admits
// unrecorded assets. The join is pinned to the asset's tenant.
func attributionCond(af *attribution.StateFilter, argIndex int) (string, []any) {
	var parts []string
	var args []any
	if len(af.States) > 0 {
		states := make([]string, len(af.States))
		for i, st := range af.States {
			states[i] = string(st)
		}
		// research/531 D6: the provider addresses leave the population. The
		// test rides on the same per-row probe (an asset with no record is
		// never one), so it adds no scan.
		notProvider := ""
		if af.NoProviderAddresses {
			notProvider = " AND NOT " + attribution.ProviderAddressSQL("aat")
		}
		parts = append(parts, fmt.Sprintf(
			"EXISTS (SELECT 1 FROM asset_attributions aat WHERE aat.asset_id = a.id AND aat.tenant_id = a.tenant_id AND aat.state = ANY($%d)%s)",
			argIndex, notProvider))
		args = append(args, pq.Array(states))
	}
	if af.Unrecorded {
		parts = append(parts, "NOT EXISTS (SELECT 1 FROM asset_attributions aat WHERE aat.asset_id = a.id AND aat.tenant_id = a.tenant_id)")
	}
	if af.ProviderAddresses {
		parts = append(parts, "EXISTS (SELECT 1 FROM asset_attributions apa WHERE apa.asset_id = a.id AND apa.tenant_id = a.tenant_id AND "+
			attribution.ProviderAddressSQL("apa")+")")
	}
	if len(parts) == 0 {
		parts = append(parts, "FALSE")
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

// scopeAndAttributionSQL builds the extra WHERE terms of the overview
// aggregates: assets in scope, the caller's data scope and the attribution
// population, so the aggregates count the same assets as the stat tiles.
func scopeAndAttributionSQL(tenantID shared.ID, scope *shared.DataScope, af *attribution.StateFilter) (string, []any) {
	args := []any{tenantID.String()}
	sqlText := " AND NOT out_of_scope_hides(a.out_of_scope_kind)"
	if scope != nil {
		cond, scopeArgs := dataScopeCondAt("a.id", scope, 2)
		sqlText += " AND " + cond
		args = append(args, scopeArgs...)
	}
	if af != nil {
		cond, afArgs := attributionCond(af, len(args)+1)
		sqlText += " AND " + cond
		args = append(args, afArgs...)
	}
	return sqlText, args
}

// GetAssetTypeBreakdown returns total and exposed counts per asset_type in a
// single query, limited to the attribution population when one is given.
func (r *AssetRepository) GetAssetTypeBreakdown(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, af *attribution.StateFilter) (map[string]asset.AssetTypeStats, error) {
	scopeSQL, args := scopeAndAttributionSQL(tenantID, scope, af)
	query := `
		SELECT
			a.asset_type,
			COUNT(*) AS total,
			COUNT(*) FILTER (WHERE ` + asset.InternetFacingSQL("a") + `) AS exposed
		FROM assets a
		WHERE a.deleted_at IS NULL AND a.tenant_id = $1` + scopeSQL + `
		GROUP BY a.asset_type
	`

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to get asset type breakdown: %w", err)
	}
	defer rows.Close()

	result := make(map[string]asset.AssetTypeStats)
	for rows.Next() {
		var assetType string
		var total, exposed int
		if err := rows.Scan(&assetType, &total, &exposed); err != nil {
			return nil, fmt.Errorf("failed to scan asset type breakdown: %w", err)
		}
		result[assetType] = asset.AssetTypeStats{Total: total, Exposed: exposed}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate asset type breakdown: %w", err)
	}

	return result, nil
}

// GetAverageRiskScore returns the average risk_score for all assets in a tenant.
func (r *AssetRepository) GetAverageRiskScore(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, af *attribution.StateFilter) (float64, error) {
	var avg float64
	scopeSQL, args := scopeAndAttributionSQL(tenantID, scope, af)
	err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE(AVG(a.risk_score), 0) FROM assets a WHERE a.deleted_at IS NULL AND a.tenant_id = $1`+scopeSQL,
		args...,
	).Scan(&avg)
	if err != nil {
		return 0, fmt.Errorf("failed to get average risk score: %w", err)
	}
	return avg, nil
}

// outOfScopeAssetsSQL is the asset list's out_of_scope filter on the alias
// "a"; empty means the default, assets in scope only.
func outOfScopeAssetsSQL(value string) (string, error) {
	if value == "" {
		value = scopedom.OutOfScopeExclude
	}
	cond, ok := scopedom.OutOfScopeFilterSQL("out_of_scope_hides(a.out_of_scope_kind)")[value]
	if !ok {
		return "", fmt.Errorf("%w: unknown out_of_scope filter", shared.ErrValidation)
	}
	return cond, nil
}

// aggregateStatsWhere builds the WHERE clause of GetAggregateStats: tenant,
// types, lenses, tags, sub-type and the caller's data scope (the same predicate as
// List, so a scoped user's totals and breakdowns count only the assets they
// can list).
func aggregateStatsWhere(tenantID shared.ID, access asset.AccessScope, types, lenses, tags []string, subType string, attributionValues []string, outOfScope string) (string, []any, error) {
	outCond, err := outOfScopeAssetsSQL(outOfScope)
	if err != nil {
		return "", nil, err
	}
	filterClause := " WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND " + outCond
	args := []any{tenantID.String()}
	idx := 2
	if len(types) > 0 {
		filterClause += fmt.Sprintf(" AND a.asset_type = ANY($%d::text[])", idx)
		args = append(args, pq.Array(types))
		idx++
	}
	if len(lenses) > 0 {
		filterClause += fmt.Sprintf(" AND a.asset_lens = ANY($%d::text[])", idx)
		args = append(args, pq.Array(lenses))
		idx++
	}
	if len(tags) > 0 {
		filterClause += fmt.Sprintf(" AND a.tags && $%d", idx)
		args = append(args, pq.Array(tags))
		idx++
	}
	if subType != "" {
		filterClause += fmt.Sprintf(" AND a.sub_type = $%d", idx)
		args = append(args, subType)
		idx++
	}
	// The list's own attribution field (assetlist.AttributionInSQL), so
	// "All assets" in the sidebar counts the assets the list shows.
	cond, states, ok, err := assetlist.AttributionInSQL(attributionValues, idx)
	if err != nil {
		return "", nil, fmt.Errorf("%w: unknown attribution filter", shared.ErrValidation)
	}
	if ok {
		filterClause += " AND " + cond
		args = append(args, pq.Array(states))
		idx++
	}
	if cond, scopeArgs := dataScopeCondition(access, tenantID.String(), idx); cond != "" {
		filterClause += " AND " + cond
		args = append(args, scopeArgs...)
	}
	return filterClause, args, nil
}

// GetAggregateStats computes all asset statistics in a SINGLE round-trip.
// Filters: types (asset_type ANY), tags (tags && — overlap, matches List semantics).
//
// The previous implementation issued 6 queries (1 totals + 5 GROUP BY breakdowns).
// This version collapses everything into one query using a CTE + UNION ALL,
// trading slightly more complex SQL for an 83% reduction in DB round-trips.
// PostgreSQL plans a single scan of the filtered CTE for all aggregates.
func (r *AssetRepository) GetAggregateStats(ctx context.Context, tenantID shared.ID, access asset.AccessScope, types, lenses, tags []string, subType string, attributionValues []string, outOfScope string, countByFields ...string) (*asset.AggregateStats, error) {
	stats := &asset.AggregateStats{
		ByType:               make(map[string]int),
		BySubType:            make(map[string]int),
		ByTypeSubType:        make(map[string]int),
		ByStatus:             make(map[string]int),
		ByCriticality:        make(map[string]int),
		ByScope:              make(map[string]int),
		ByExposure:           make(map[string]int),
		MetadataCounts:       make(map[string]map[string]int),
		ByDataClassification: make(map[string]int),
		ByEnvironment:        make(map[string]int),
		ByProvider:           make(map[string]int),
		ByInternetFacing:     make(map[string]int),
		ByHasOwner:           make(map[string]int),
		ByControlPlane:       make(map[string]int),
		ByBusinessUnit:       make(map[string]int),
	}

	// Build the WHERE clause once.
	filterClause, args, err := aggregateStatsWhere(tenantID, access, types, lenses, tags, subType, attributionValues, outOfScope)
	if err != nil {
		return nil, err
	}

	// One query, three columns:
	//   category — which aggregate this row belongs to
	//   key      — the breakdown key (empty for scalar aggregates)
	//   value    — float8 so it carries both COUNT(*) and AVG(risk_score)
	//
	// Postgres will plan a single scan of `filtered` for all the inline
	// SELECTs that follow. The findings CTE is restricted to the filtered
	// asset id set so we never touch findings rows for assets we filtered out.
	query := fmt.Sprintf(`
WITH filtered AS (
  SELECT a.id, a.asset_type, a.sub_type, a.status, a.criticality, a.scope, a.exposure, a.risk_score, a.properties,
         `+asset.InternetFacingSQL("a")+` AS internet_facing, a.data_classification, a.environment, a.provider, a.tenant_id
  FROM assets a
  %s
),
finding_counts AS (
  -- Open findings only (vulnerability.OpenStatusSQL): the same set as each
  -- row's finding_count and the has_findings filter, so "N with findings"
  -- and the findings total agree with the list.
  SELECT f.asset_id, COUNT(*)::bigint AS cnt
  FROM findings f
  WHERE f.tenant_id = $1 AND f.asset_id IN (SELECT id FROM filtered) AND NOT f.branch_only
    AND `+vulnerability.OpenStatusSQL("f.status")+` AND `+vulnerability.NotHeldSQL("f.verification_state")+`
  GROUP BY f.asset_id
)
SELECT category, key, value FROM (
  SELECT 'total'::text          AS category, ''::text          AS key, COUNT(*)::float8 AS value FROM filtered
  UNION ALL
  SELECT 'risk_avg',              '',                                  COALESCE(AVG(risk_score), 0)::float8 FROM filtered
  UNION ALL
  SELECT 'with_findings',         '',                                  (SELECT COUNT(*)::float8 FROM finding_counts)
  UNION ALL
  SELECT 'findings_total',        '',                                  (SELECT COALESCE(SUM(cnt), 0)::float8 FROM finding_counts)
  UNION ALL
  SELECT 'high_risk',             '',                                  COUNT(*)::float8 FROM filtered WHERE risk_score >= 70
  UNION ALL
  SELECT 'asset_type',            asset_type,                          COUNT(*)::float8 FROM filtered GROUP BY asset_type
  UNION ALL
  SELECT 'sub_type',              sub_type,                            COUNT(*)::float8 FROM filtered WHERE sub_type IS NOT NULL AND sub_type != '' GROUP BY sub_type
  UNION ALL
  SELECT 'type_sub_type',         asset_type || COALESCE('/' || NULLIF(sub_type, ''), ''), COUNT(*)::float8 FROM filtered GROUP BY 2
  UNION ALL
  SELECT 'status',                status,                              COUNT(*)::float8 FROM filtered GROUP BY status
  UNION ALL
  SELECT 'criticality',           criticality,                         COUNT(*)::float8 FROM filtered GROUP BY criticality
  UNION ALL
  SELECT 'scope',                 scope,                               COUNT(*)::float8 FROM filtered GROUP BY scope
  UNION ALL
  SELECT 'exposure',              exposure,                            COUNT(*)::float8 FROM filtered GROUP BY exposure
  UNION ALL
  SELECT 'internet_facing',       CASE WHEN internet_facing THEN 'true' ELSE 'false' END, COUNT(*)::float8 FROM filtered GROUP BY 2
  UNION ALL
  SELECT 'data_classification',   COALESCE(data_classification, 'unset'), COUNT(*)::float8 FROM filtered GROUP BY 2
  UNION ALL
  SELECT 'environment',           COALESCE(environment, 'unset'),         COUNT(*)::float8 FROM filtered GROUP BY 2
  UNION ALL
  SELECT 'provider',              COALESCE(provider, 'unset'),            COUNT(*)::float8 FROM filtered GROUP BY 2
  UNION ALL
  SELECT 'has_owner',
    CASE WHEN EXISTS (
      SELECT 1 FROM asset_owners ao
      WHERE ao.asset_id = f.id
        AND (ao.group_id IS NULL OR ao.group_id IN (SELECT id FROM groups WHERE tenant_id = $1))
        AND (ao.user_id  IS NULL OR ao.user_id  IN (SELECT user_id FROM tenant_members WHERE tenant_id = $1))
    ) THEN 'true' ELSE 'false' END,
    COUNT(*)::float8
  FROM filtered f GROUP BY 2
  UNION ALL
  SELECT 'control_plane',
    CASE WHEN EXISTS (
      SELECT 1 FROM asset_relationships ar
      WHERE ar.target_asset_id = f.id AND ar.is_control_plane = true AND ar.tenant_id = f.tenant_id
    ) THEN 'true' ELSE 'false' END,
    COUNT(*)::float8
  FROM filtered f GROUP BY 2
  UNION ALL
  SELECT 'business_unit', ba.business_unit_id::text, COUNT(*)::float8
  FROM `+unitMembersSQL(memberOfSQL("SELECT id FROM filtered"))+` ba
  GROUP BY ba.business_unit_id
) sub
`, filterClause)

	// Append metadata count queries for requested JSONB property
	// fields. Each field adds a UNION ALL that groups by the
	// property value.
	//
	// Hardening: the regex restricts `field` to a safe subset, but
	// CodeQL's go/sql-injection rule still flagged the Sprintf
	// interpolation because it doesn't model the regex guard.
	// Rewriting with `$N` parameter binding removes the tainted
	// flow entirely — PG accepts a parameter in every position
	// `field` used (JSONB `->>` operator, `?` existence operator,
	// and a string-concat for the category label). The regex is
	// retained as an early reject because the DB would accept
	// weird-but-unused keys like "1" or "foo bar" and we want a
	// 400-style early failure rather than a noisy 0-row group.
	validField := regexp.MustCompile(`^[a-z][a-z0-9_]{0,49}$`)
	for _, field := range countByFields {
		if !validField.MatchString(field) {
			continue
		}
		// Insert before the closing ") sub" by replacing it.
		query = strings.TrimSuffix(strings.TrimSpace(query), ") sub")
		paramIdx := len(args) + 1 // $N for the field name
		query += fmt.Sprintf(`
  UNION ALL
  SELECT 'meta:' || $%d, COALESCE(a.properties->>$%d, 'null'), COUNT(*)::float8
  FROM filtered a
  WHERE a.properties ? $%d
  GROUP BY a.properties->>$%d
) sub
`, paramIdx, paramIdx, paramIdx, paramIdx)
		args = append(args, field)
	}

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to get aggregate stats: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var category, key string
		var value float64
		if err := rows.Scan(&category, &key, &value); err != nil {
			return nil, fmt.Errorf("failed to scan aggregate stats row: %w", err)
		}
		switch category {
		case "total":
			stats.Total = int(value)
		case "risk_avg":
			stats.RiskScoreAvg = value
		case "with_findings":
			stats.WithFindings = int(value)
		case "findings_total":
			stats.FindingsTotal = int(value)
		case "high_risk":
			stats.HighRiskCount = int(value)
		case "asset_type":
			stats.ByType[key] = int(value)
		case "sub_type":
			stats.BySubType[key] = int(value)
		case "type_sub_type":
			stats.ByTypeSubType[key] = int(value)
		case "status":
			stats.ByStatus[key] = int(value)
		case "criticality":
			stats.ByCriticality[key] = int(value)
		case "scope":
			stats.ByScope[key] = int(value)
		case "exposure":
			stats.ByExposure[key] = int(value)
		case "internet_facing":
			stats.ByInternetFacing[key] = int(value)
		case "data_classification":
			stats.ByDataClassification[key] = int(value)
		case "environment":
			stats.ByEnvironment[key] = int(value)
		case "provider":
			stats.ByProvider[key] = int(value)
		case "has_owner":
			stats.ByHasOwner[key] = int(value)
		case "control_plane":
			stats.ByControlPlane[key] = int(value)
		case "business_unit":
			stats.ByBusinessUnit[key] = int(value)
		default:
			// Handle dynamic metadata counts: "meta:field_name"
			if strings.HasPrefix(category, "meta:") {
				field := strings.TrimPrefix(category, "meta:")
				if stats.MetadataCounts[field] == nil {
					stats.MetadataCounts[field] = make(map[string]int)
				}
				stats.MetadataCounts[field][key] = int(value)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating aggregate stats: %w", err)
	}

	return stats, nil
}

// Bounds on the property-facet query. Facets expand every JSONB key (and
// every array element) of every asset they read, so the work grows with the
// inventory times the property width. These caps keep one request bounded:
//
//   - facetSampleAssets: only the most recently updated assets in the caller's
//     scope are expanded. On a larger inventory the counts are counts within
//     that sample (a lower bound), which is what a facet hint needs.
//   - facetMaxArrayElems: at most this many elements of one array property
//     are expanded per asset.
//   - facetMaxValuesPerKey: values per key returned from the database (the
//     response already kept only the top 20; the cut now happens in SQL, so
//     the long tail never crosses the wire). The per-key count still sums
//     every value in the sample.
const (
	facetSampleAssets    = 5000
	facetMaxArrayElems   = 50
	facetMaxValuesPerKey = 20
)

// GetPropertyFacets returns distinct JSONB property keys and their top values.
// Uses a single query that expands JSONB keys and values together, then groups
// in Go — replacing the previous 1+N query pattern. It reads only the assets
// the caller may list (access = the list's data scope) and is bounded by the
// facet* constants above.
// GetInventoryOverview counts the tenant's assets the caller may list per
// (lens, type, sub_type) in one GROUP BY: the in-inventory total, the
// unowned, high-risk (>= 70) and first-seen-this-week ones among them, and
// the names in the attribution review queue. The output has one row per
// stored (type, sub_type) pair, never one per asset.
func (r *AssetRepository) GetInventoryOverview(ctx context.Context, tenantID shared.ID, access asset.AccessScope) ([]asset.InventoryOverviewRow, error) {
	where := "a.deleted_at IS NULL AND a.tenant_id = $1 AND NOT out_of_scope_hides(a.out_of_scope_kind)"
	args := []any{tenantID.String()}
	if cond, scopeArgs := dataScopeCondition(access, tenantID.String(), 2); cond != "" {
		where += " AND " + cond
		args = append(args, scopeArgs...)
	}
	query := `
WITH scoped AS (
  SELECT a.id, a.asset_type, COALESCE(a.sub_type, '') AS sub_type, COALESCE(a.asset_lens, '') AS lens,
         a.risk_score, a.first_seen,
         NOT EXISTS (SELECT 1 FROM asset_attributions iv WHERE iv.asset_id = a.id AND iv.tenant_id = a.tenant_id
                     AND (iv.state IN ('needs_review', 'candidate', 'rejected') OR ` + attribution.ProviderAddressSQL("iv") + `)) AS in_inventory,
         EXISTS (SELECT 1 FROM asset_attributions rq WHERE rq.asset_id = a.id AND rq.tenant_id = a.tenant_id
                 AND rq.state IN ('needs_review', 'candidate')) AS in_review,
         EXISTS (SELECT 1 FROM asset_owners ao WHERE ao.asset_id = a.id
                 AND (ao.group_id IS NULL OR ao.group_id IN (SELECT id FROM groups WHERE tenant_id = $1))
                 AND (ao.user_id IS NULL OR ao.user_id IN (SELECT user_id FROM tenant_members WHERE tenant_id = $1))) AS owned
  FROM assets a
  WHERE ` + where + `
)
SELECT lens, asset_type, sub_type,
       COUNT(*) FILTER (WHERE in_inventory),
       COUNT(*) FILTER (WHERE in_inventory AND NOT owned),
       COUNT(*) FILTER (WHERE in_inventory AND risk_score >= 70),
       COUNT(*) FILTER (WHERE in_inventory AND first_seen >= now() - interval '7 days'),
       COUNT(*) FILTER (WHERE in_review)
FROM scoped
GROUP BY lens, asset_type, sub_type
ORDER BY lens, asset_type, sub_type`
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to get inventory overview: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []asset.InventoryOverviewRow
	for rows.Next() {
		var row asset.InventoryOverviewRow
		if err := rows.Scan(&row.Lens, &row.Type, &row.SubType, &row.Total, &row.Unowned,
			&row.HighRisk, &row.New7d, &row.NeedsReview); err != nil {
			return nil, fmt.Errorf("failed to scan inventory overview row: %w", err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (r *AssetRepository) GetPropertyFacets(ctx context.Context, tenantID shared.ID, access asset.AccessScope, types []string, subType string) ([]asset.PropertyFacet, error) {
	// Build optional extra filter clauses (applied inside the sample CTE).
	extraWhere := ""
	args := []any{tenantID.String()}
	idx := 2

	if len(types) > 0 {
		extraWhere += fmt.Sprintf(" AND a.asset_type = ANY($%d::text[])", idx)
		args = append(args, pq.Array(types))
		idx++
	}
	if subType != "" {
		extraWhere += fmt.Sprintf(" AND a.sub_type = $%d", idx)
		args = append(args, subType)
		idx++
	}
	// Data scope: the same predicate as List, so a scoped user never sees a
	// value (or a count) that only an asset outside their scope carries.
	if cond, scopeArgs := dataScopeCondition(access, tenantID.String(), idx); cond != "" {
		extraWhere += " AND " + cond
		args = append(args, scopeArgs...)
	}

	// Single query: expand every JSONB key/value pair per sampled asset, then
	// aggregate. For scalar values: extract via ->> (returns text).
	// For array values: unwrap via jsonb_array_elements_text (returns individual elements).
	// This prevents arrays like ["ns1.cloudflare.com","ns2.cloudflare.com"] appearing
	// as a single facet value.
	query := fmt.Sprintf(`
		WITH sample AS (
			SELECT a.properties
			FROM assets a
			WHERE a.deleted_at IS NULL AND a.tenant_id = $1
			  AND NOT out_of_scope_hides(a.out_of_scope_kind)
			  AND a.properties IS NOT NULL
			  AND a.properties != '{}'::jsonb
			  %[1]s
			ORDER BY a.updated_at DESC
			LIMIT %[2]d
		),
		pairs AS (
			-- Scalar values (strings, numbers, booleans)
			SELECT k AS key, s.properties ->> k AS val
			FROM sample s, jsonb_object_keys(s.properties) AS k
			WHERE jsonb_typeof(s.properties -> k) NOT IN ('array', 'object')
			UNION ALL
			-- Array values: unwrap each element (bounded per asset)
			SELECT k AS key, e.val
			FROM sample s, jsonb_object_keys(s.properties) AS k,
			     LATERAL (
			         SELECT x AS val
			         FROM jsonb_array_elements_text(
			             CASE WHEN jsonb_typeof(s.properties -> k) = 'array'
			                  THEN s.properties -> k ELSE '[]'::jsonb END) AS x
			         LIMIT %[3]d
			     ) e
		),
		counted AS (
			SELECT key, val, COUNT(*) AS cnt
			FROM pairs
			WHERE key NOT IN ('dns_records', 'ports', 'interfaces', 'tags')
			  AND val IS NOT NULL
			  AND val != ''
			GROUP BY key, val
		),
		ranked AS (
			SELECT key, val, cnt,
			       SUM(cnt) OVER (PARTITION BY key) AS key_total,
			       ROW_NUMBER() OVER (PARTITION BY key ORDER BY cnt DESC, val) AS rn
			FROM counted
		)
		SELECT key, val, cnt, key_total
		FROM ranked
		WHERE rn <= %[4]d
		ORDER BY key, cnt DESC, val
	`, extraWhere, facetSampleAssets, facetMaxArrayElems, facetMaxValuesPerKey)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to get property facets: %w", err)
	}
	defer func() { _ = rows.Close() }()

	// Group results by key in insertion order; track per-key asset count.
	type facetAccum struct {
		values     []string
		totalCount int // sum of per-value counts (≈ asset count for this key)
	}
	order := make([]string, 0, 15)
	accum := make(map[string]*facetAccum)

	for rows.Next() {
		var key, val string
		var cnt, keyTotal int
		if err := rows.Scan(&key, &val, &cnt, &keyTotal); err != nil {
			return nil, fmt.Errorf("failed to scan facet row: %w", err)
		}

		if _, seen := accum[key]; !seen {
			// key_total sums every value of the key, including those past
			// the per-key cut, so the count matches the uncut behavior.
			accum[key] = &facetAccum{totalCount: keyTotal}
			order = append(order, key)
		}
		fa := accum[key]
		// The SQL already keeps only the top values per key (ordered by cnt DESC).
		if len(fa.values) < facetMaxValuesPerKey {
			fa.values = append(fa.values, val)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating facet rows: %w", err)
	}

	// Build facets: skip keys with total_count < 2, limit to top 15 keys by count.
	const maxKeys = 15
	const minCount = 2

	facets := make([]asset.PropertyFacet, 0, len(order))
	for _, key := range order {
		fa := accum[key]
		if fa.totalCount < minCount {
			continue
		}
		facets = append(facets, asset.PropertyFacet{
			Key:    key,
			Label:  formatPropertyLabel(key),
			Values: fa.values,
			Count:  fa.totalCount,
		})
		if len(facets) == maxKeys {
			break
		}
	}

	return facets, nil
}

// formatPropertyLabel is the facet label of a property key: the property
// schema's label (RFC-042 §6.3.9), the same one the asset detail shows; for
// a key outside the schema, the key in Title Case.
// Handles: snake_case, camelCase, PascalCase, ALLCAPS, and mixtures.
func formatPropertyLabel(key string) string {
	if p, ok := asset.LookupProperty(key); ok {
		return p.Label
	}
	// Step 1: insert space before uppercase letters in camelCase/PascalCase
	// but NOT between consecutive uppercase (e.g., "BIOS" stays "BIOS")
	var b strings.Builder
	for i, r := range key {
		if i > 0 && r >= 'A' && r <= 'Z' {
			prev := rune(key[i-1])
			// Insert space if prev is lowercase, OR prev is uppercase but next (if exists) is lowercase
			// This handles: "camelCase" -> "camel Case", "BIOSUuid" -> "BIOS Uuid"
			if prev >= 'a' && prev <= 'z' {
				b.WriteRune(' ')
			} else if prev >= 'A' && prev <= 'Z' && i+1 < len(key) && key[i+1] >= 'a' && key[i+1] <= 'z' {
				b.WriteRune(' ')
			}
		}
		b.WriteRune(r)
	}
	result := b.String()

	// Step 2: replace underscores with spaces
	result = strings.ReplaceAll(result, "_", " ")

	// Step 3: title case each word
	words := strings.Fields(result) // splits on any whitespace
	for i, w := range words {
		if len(w) > 0 {
			// Keep ALL_CAPS words as-is (acronyms like BIOS, UUID, IP)
			allUpper := true
			for _, c := range w {
				if c < 'A' || c > 'Z' {
					allUpper = false
					break
				}
			}
			if !allUpper {
				words[i] = strings.ToUpper(w[:1]) + strings.ToLower(w[1:])
			}
		}
	}
	return strings.Join(words, " ")
}

// SetCrownJewel sets an asset's crown-jewel flag and its business impact
// in one statement, scoped to the tenant. It is the only writer of
// assets.is_crown_jewel: Create, Update and the ingest upsert never touch it,
// so a save of a stale entity cannot undo the decision.
func (r *AssetRepository) SetCrownJewel(ctx context.Context, tenantID, assetID shared.ID, isCrownJewel bool, impactScore float64, impactNotes string) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE assets
		   SET is_crown_jewel = $3,
		       properties = COALESCE(properties, '{}'::jsonb)
		           || jsonb_build_object('business_impact_score', $4::numeric, 'business_impact_notes', $5::text),
		       updated_at = NOW()
		 WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
		tenantID.String(), assetID.String(), isCrownJewel, impactScore, impactNotes)
	if err != nil {
		return fmt.Errorf("set crown jewel: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set crown jewel: %w", err)
	}
	if n == 0 {
		return shared.ErrNotFound
	}
	return nil
}

// ListAllNodes fetches every asset for the tenant as lightweight graph nodes.
// Used by attack path scoring to build the full in-memory directed graph.
// Only the columns needed for scoring are fetched.
func (r *AssetRepository) ListAllNodes(ctx context.Context, tenantID shared.ID) ([]asset.AssetNode, error) {
	query := `
		SELECT
			a.id,
			a.name,
			a.asset_type,
			COALESCE(a.sub_type, ''),
			a.exposure,
			a.criticality,
			a.risk_score,
			a.is_crown_jewel,
			COALESCE(fc.finding_count, 0),
			COALESCE(fc.shared_count, 0)
		FROM assets a
		-- Every asset of the tenant is read, so the counts come from ONE pass
		-- over the tenant's findings (hash aggregate) joined by asset id. The
		-- per-asset LATERAL count it replaces ran one index probe per asset:
		-- 2-10 s for a 110k-asset / 525k-finding tenant against 0.75-1.2 s.
		-- Counts the OPEN findings of the asset (the OpenStatuses set): closed
		-- and dispositioned findings must not raise an asset's attack-path score.
		LEFT JOIN (
			SELECT f.asset_id, COUNT(*) AS finding_count,
				COUNT(*) FILTER (WHERE f.source <> 'pentest') AS shared_count
			FROM findings f
			WHERE f.tenant_id = $1 AND f.asset_id IS NOT NULL AND NOT f.branch_only AND NOT f.asset_out_of_scope
				AND ` + vulnerability.OpenStatusSQL("f.status") + ` AND ` + vulnerability.NotHeldSQL("f.verification_state") + `
			GROUP BY f.asset_id
		) fc ON fc.asset_id = a.id
		WHERE a.deleted_at IS NULL AND a.tenant_id = $1
			-- A path ends at a hidden asset: it is gone or not ours. One that
			-- must not be scanned still exists and stays a step.
			AND NOT out_of_scope_hides(a.out_of_scope_kind) AND a.status NOT IN ('archived', 'inactive')
		ORDER BY a.created_at
	`
	rows, err := r.db.QueryContext(ctx, query, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("list all nodes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var nodes []asset.AssetNode
	for rows.Next() {
		var n asset.AssetNode
		if scanErr := rows.Scan(
			&n.ID, &n.Name, &n.AssetType, &n.SubType, &n.Exposure,
			&n.Criticality, &n.RiskScore, &n.IsCrownJewel, &n.FindingCount, &n.SharedFindingCount,
		); scanErr != nil {
			return nil, fmt.Errorf("scan node: %w", scanErr)
		}
		nodes = append(nodes, n)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate nodes: %w", err)
	}
	return nodes, nil
}

// propertiesCondition is the attribute filter (the properties param): AND
// across keys, OR within a key's values, each value matching the property
// as text or as an element of an array property. Keys and values are bound
// from $argIndex; "" when there is nothing to filter.
func propertiesCondition(props map[string][]string, argIndex int) (string, []any) {
	keys := make([]string, 0, len(props))
	for k, vals := range props {
		if len(vals) > 0 {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return "", nil
	}
	sort.Strings(keys)
	conds := make([]string, 0, len(keys))
	var args []any
	for _, key := range keys {
		keyIdx := argIndex
		args = append(args, key)
		argIndex++
		orParts := make([]string, 0, len(props[key]))
		for _, v := range props[key] {
			orParts = append(orParts, fmt.Sprintf(
				"(a.properties ->> $%d = $%d OR a.properties -> $%d @> to_jsonb($%d::text))",
				keyIdx, argIndex, keyIdx, argIndex))
			args = append(args, v)
			argIndex++
		}
		conds = append(conds, "("+strings.Join(orParts, " OR ")+")")
	}
	return strings.Join(conds, " AND "), args
}
