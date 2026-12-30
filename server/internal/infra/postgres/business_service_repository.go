package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/businessservice"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/sqlnull"
)

// BusinessServiceRepository stores business services and their asset links.
// Every statement filters on the caller's tenant; a statement on
// business_service_assets also reaches its service through
// business_services.tenant_id, so a link is never read or written through
// another tenant's service.
type BusinessServiceRepository struct {
	db *DB
}

// NewBusinessServiceRepository creates the repository.
func NewBusinessServiceRepository(db *DB) *BusinessServiceRepository {
	return &BusinessServiceRepository{db: db}
}

var _ businessservice.Repository = (*BusinessServiceRepository)(nil)

// businessServiceColumns is the column list scanBusinessService reads, the
// asset count last.
const businessServiceColumns = `id, name, description, criticality, compliance_scope,
	handles_pii, handles_phi, handles_financial,
	availability_target, rpo_minutes, rto_minutes,
	owner_name, owner_email, created_at, updated_at`

// businessServiceAssetCountColumn is the number of distinct tenant assets
// linked to the service, as a correlated subquery on the business_services
// row, so a list page costs one query.
const businessServiceAssetCountColumn = `(SELECT COUNT(DISTINCT bsa.asset_id)
		   FROM business_service_assets bsa
		   JOIN assets a ON a.id = bsa.asset_id AND a.tenant_id = business_services.tenant_id
		  WHERE bsa.service_id = business_services.id) AS asset_count`

// businessServiceVisibleFrame is the row predicate of businessServiceReadFrame
// alone, with only the arguments it uses: an unrestricted scope (an
// administrator from whom private program assets are hidden) sees every
// service, so its predicate is TRUE and takes no argument.
func businessServiceVisibleFrame(scope *shared.DataScope, first int) (string, []any) {
	if !scope.Restricted() {
		return sqlTrue, nil
	}
	return filterspec.BusinessServiceVisibleSQL("business_services.id", scope, first)
}

// businessServiceReadFrame is how a read of business_services rows follows
// the reader's scope, with its placeholders at $first (user id) and
// $first+1 (tenant id) and those arguments (none for a nil scope):
//   - visible: the row predicate (TRUE unless the scope is restricted): a
//     restricted reader sees a service only when it links an asset in their
//     scope;
//   - countCol: asset_count counting only the linked assets in the scope.
func businessServiceReadFrame(scope *shared.DataScope, first int) (visible, countCol string, args []any) {
	if scope == nil {
		return sqlTrue, businessServiceAssetCountColumn, nil
	}
	cond, args := filterspec.ScopeSQL("bsa.asset_id", scope, first)
	countCol = `(SELECT COUNT(DISTINCT bsa.asset_id)
		   FROM business_service_assets bsa
		   JOIN assets a ON a.id = bsa.asset_id AND a.tenant_id = business_services.tenant_id
		  WHERE bsa.service_id = business_services.id AND ` + cond + `) AS asset_count`
	visible, _ = businessServiceVisibleFrame(scope, first)
	return visible, countCol, args
}

// List returns one page of the services the reader sees and their total.
func (r *BusinessServiceRepository) List(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit, offset int) ([]businessservice.Record, int64, error) {
	visible, args := businessServiceVisibleFrame(scope, 2)
	var total int64
	//nolint:gosec // G701: visible is fixed SQL (filterspec fragments); every value is a bind argument
	if err := r.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM business_services WHERE tenant_id = $1 AND "+visible,
		append([]any{tenantID.String()}, args...)...,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count business services: %w", err)
	}

	visible, countCol, scopeArgs := businessServiceReadFrame(scope, 4)
	//nolint:gosec // G701: visible and countCol are fixed SQL (filterspec fragments); every value is a bind argument
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+businessServiceColumns+`, `+countCol+`
		   FROM business_services
		  WHERE tenant_id = $1 AND `+visible+`
		  ORDER BY created_at DESC, id DESC
		  LIMIT $2 OFFSET $3`,
		append([]any{tenantID.String(), limit, offset}, scopeArgs...)...,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("list business services: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	items := make([]businessservice.Record, 0, min(max(limit, 0), 100))
	for rows.Next() {
		bs, err := scanBusinessService(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("scan business service: %w", err)
		}
		items = append(items, bs)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("business service rows: %w", err)
	}
	return items, total, nil
}

// Get returns a service of the tenant the reader sees.
func (r *BusinessServiceRepository) Get(ctx context.Context, tenantID, id shared.ID, scope *shared.DataScope) (businessservice.Record, error) {
	visible, countCol, scopeArgs := businessServiceReadFrame(scope, 3)
	//nolint:gosec // G701: visible and countCol are fixed SQL (filterspec fragments); every value is a bind argument
	bs, err := scanBusinessService(r.db.QueryRowContext(ctx,
		`SELECT `+businessServiceColumns+`, `+countCol+`
		   FROM business_services
		  WHERE tenant_id = $1 AND id = $2 AND `+visible,
		append([]any{tenantID.String(), id.String()}, scopeArgs...)...,
	))
	return bs, businessServiceErr(err, "get business service")
}

// VisibleExists reports whether the service is the tenant's and visible to
// the reader; orUnlinked also accepts a service with no linked asset.
func (r *BusinessServiceRepository) VisibleExists(ctx context.Context, tenantID, id shared.ID, scope *shared.DataScope, orUnlinked bool) (bool, error) {
	visible, args := businessServiceVisibleFrame(scope, 3)
	if orUnlinked {
		visible = `(` + visible + ` OR NOT EXISTS (
		        SELECT 1 FROM business_service_assets e
		         WHERE e.tenant_id = $1 AND e.service_id = business_services.id))`
	}
	var ok bool
	//nolint:gosec // G701: visible is fixed SQL (filterspec fragments); every value is a bind argument
	err := r.db.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM business_services WHERE tenant_id = $1 AND id = $2 AND "+visible+")",
		append([]any{tenantID.String(), id.String()}, args...)...,
	).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("business service visibility: %w", err)
	}
	return ok, nil
}

// LinkedAssetIDs returns the ids of every asset linked to the service.
func (r *BusinessServiceRepository) LinkedAssetIDs(ctx context.Context, tenantID, id shared.ID) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT bsa.asset_id FROM business_service_assets bsa
		   JOIN business_services bs ON bs.id = bsa.service_id
		  WHERE bs.tenant_id = $1 AND bsa.service_id = $2`, tenantID.String(), id.String())
	if err != nil {
		return nil, fmt.Errorf("business service links: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	var ids []shared.ID
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("business service link scan: %w", err)
		}
		aid, err := shared.IDFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("business service link id: %w", err)
		}
		ids = append(ids, aid)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("business service link rows: %w", err)
	}
	return ids, nil
}

// Create stores a new service for the tenant.
func (r *BusinessServiceRepository) Create(ctx context.Context, tenantID shared.ID, in businessservice.Input) (businessservice.Record, error) {
	bs, err := scanBusinessService(r.db.QueryRowContext(ctx,
		`INSERT INTO business_services
		        (tenant_id, name, description, criticality, compliance_scope,
		         handles_pii, handles_phi, handles_financial,
		         availability_target, rpo_minutes, rto_minutes,
		         owner_name, owner_email)
		 VALUES ($1, $2, $3, COALESCE(NULLIF($4,''), 'medium'), $5,
		         COALESCE($6, false), COALESCE($7, false), COALESCE($8, false),
		         $9, $10, $11, $12, $13)
		 RETURNING `+businessServiceColumns+`, `+businessServiceAssetCountColumn,
		tenantID.String(), in.Name, in.Description, in.Criticality,
		pq.StringArray(in.ComplianceScope),
		in.HandlesPII, in.HandlesPHI, in.HandlesFinancial,
		nullable(in.AvailabilityTarget), nullable(in.RPOMinutes), nullable(in.RTOMinutes),
		in.OwnerName, in.OwnerEmail,
	))
	if err != nil {
		return bs, fmt.Errorf("create business service: %w", err)
	}
	return bs, nil
}

// Update rewrites a service of the tenant whose criticality is still
// in.ExpectCriticality.
func (r *BusinessServiceRepository) Update(ctx context.Context, tenantID, id shared.ID, in businessservice.UpdateInput, scope *shared.DataScope) (businessservice.Record, error) {
	// $15 keeps the stored owner e-mail; $16 is the criticality the
	// caller's decision was made on, so a concurrent change misses.
	_, countCol, scopeArgs := businessServiceReadFrame(scope, 17)
	//nolint:gosec // G701: countCol is fixed SQL (filterspec fragments); every value is a bind argument
	bs, err := scanBusinessService(r.db.QueryRowContext(ctx,
		`UPDATE business_services
		    SET name = $3, description = $4,
		        criticality = COALESCE(NULLIF($5,''), criticality),
		        compliance_scope = $6,
		        handles_pii = COALESCE($7, handles_pii),
		        handles_phi = COALESCE($8, handles_phi),
		        handles_financial = COALESCE($9, handles_financial),
		        availability_target = $10,
		        rpo_minutes = $11,
		        rto_minutes = $12,
		        owner_name = $13,
		        owner_email = CASE WHEN $15::boolean THEN owner_email ELSE $14 END,
		        updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2 AND criticality IS NOT DISTINCT FROM $16
		 RETURNING `+businessServiceColumns+`, `+countCol,
		append([]any{tenantID.String(), id.String(), in.Name, in.Description, in.Criticality,
			pq.StringArray(in.ComplianceScope),
			in.HandlesPII, in.HandlesPHI, in.HandlesFinancial,
			nullable(in.AvailabilityTarget), nullable(in.RPOMinutes), nullable(in.RTOMinutes),
			in.OwnerName, in.OwnerEmail, in.KeepOwnerEmail, in.ExpectCriticality}, scopeArgs...)...,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return bs, businessservice.ErrChanged
	}
	if err != nil {
		return bs, fmt.Errorf("update business service: %w", err)
	}
	return bs, nil
}

// Delete removes a service of the tenant and returns its name.
func (r *BusinessServiceRepository) Delete(ctx context.Context, tenantID, id shared.ID) (string, error) {
	var name string
	err := r.db.QueryRowContext(ctx,
		"DELETE FROM business_services WHERE tenant_id = $1 AND id = $2 RETURNING name",
		tenantID.String(), id.String(),
	).Scan(&name)
	return name, businessServiceErr(err, "delete business service")
}

// AssetExists reports whether the asset is a live asset of the tenant.
func (r *BusinessServiceRepository) AssetExists(ctx context.Context, tenantID, assetID shared.ID) (bool, error) {
	var ok bool
	if err := r.db.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM assets WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL)",
		tenantID.String(), assetID.String(),
	).Scan(&ok); err != nil {
		return false, fmt.Errorf("business service link asset check: %w", err)
	}
	return ok, nil
}

// LinkAsset links a live asset of the tenant to a service of the tenant. The
// service and the asset are both read on the tenant inside the statement,
// so no link is written under another tenant's service.
func (r *BusinessServiceRepository) LinkAsset(ctx context.Context, tenantID, id, assetID shared.ID, dependencyType string) error {
	var matched int
	err := r.db.QueryRowContext(ctx,
		`WITH src AS (
		     SELECT bs.tenant_id, bs.id AS service_id, a.id AS asset_id
		       FROM business_services bs
		       JOIN assets a ON a.tenant_id = bs.tenant_id AND a.id = $3 AND a.deleted_at IS NULL
		      WHERE bs.tenant_id = $1 AND bs.id = $2
		 ), ins AS (
		     INSERT INTO business_service_assets (tenant_id, service_id, asset_id, dependency_type)
		     SELECT tenant_id, service_id, asset_id, COALESCE(NULLIF($4,''), 'runs_on') FROM src
		     ON CONFLICT DO NOTHING
		 )
		 SELECT COUNT(*) FROM src`,
		tenantID.String(), id.String(), assetID.String(), dependencyType,
	).Scan(&matched)
	if err != nil {
		return fmt.Errorf("link business service asset: %w", err)
	}
	if matched == 0 {
		return shared.ErrNotFound
	}
	return nil
}

// UnlinkAsset removes the link of an asset to a service of the tenant.
func (r *BusinessServiceRepository) UnlinkAsset(ctx context.Context, tenantID, id, assetID shared.ID) error {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM business_service_assets bsa
		  USING business_services bs
		  WHERE bs.id = bsa.service_id AND bs.tenant_id = $1
		    AND bsa.tenant_id = $1 AND bsa.service_id = $2 AND bsa.asset_id = $3`,
		tenantID.String(), id.String(), assetID.String(),
	)
	if err != nil {
		return fmt.Errorf("unlink business service asset: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("unlink business service asset: %w", err)
	}
	if n == 0 {
		return shared.ErrNotFound
	}
	return nil
}

// ListAssets returns at most limit live assets linked to a service of the
// tenant, newest link first.
func (r *BusinessServiceRepository) ListAssets(ctx context.Context, tenantID, id shared.ID, limit int) ([]businessservice.AssetLink, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT bsa.asset_id, bsa.dependency_type, bsa.created_at,
		        a.name, a.asset_type
		   FROM business_service_assets bsa
		   JOIN business_services bs ON bs.id = bsa.service_id AND bs.tenant_id = $1
		   JOIN assets a ON a.id = bsa.asset_id AND a.tenant_id = $1 AND a.deleted_at IS NULL
		  WHERE bsa.tenant_id = $1 AND bsa.service_id = $2
		  ORDER BY bsa.created_at DESC, bsa.id DESC
		  LIMIT $3`,
		tenantID.String(), id.String(), limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list business service assets: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	items := make([]businessservice.AssetLink, 0, min(max(limit, 0), 100))
	for rows.Next() {
		var link businessservice.AssetLink
		if err := sqlnull.ScanAsZero(rows,
			&link.AssetID, &link.DependencyType, &link.CreatedAt,
			&link.AssetName, &link.AssetType,
		); err != nil {
			return nil, fmt.Errorf("scan business service asset: %w", err)
		}
		items = append(items, link)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("business service asset rows: %w", err)
	}
	return items, nil
}

// businessServiceErr maps a missing row to shared.ErrNotFound and wraps any
// other error with what was being done.
func businessServiceErr(err error, what string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return shared.ErrNotFound
	default:
		return fmt.Errorf("%s: %w", what, err)
	}
}

// nullable is the value behind p, or NULL when p is nil.
func nullable[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}

// scanBusinessService scans businessServiceColumns and the asset count.
func scanBusinessService(s interface{ Scan(dest ...any) error }) (businessservice.Record, error) {
	var bs businessservice.Record
	var (
		desc, criticality, ownerName, ownerEmail sql.NullString
		complianceScope                          pq.StringArray
		availabilityTarget                       sql.NullFloat64
		rpoMinutes, rtoMinutes                   sql.NullInt64
	)
	if err := sqlnull.ScanAsZero(s,
		&bs.ID, &bs.Name, &desc, &criticality, &complianceScope,
		&bs.HandlesPII, &bs.HandlesPHI, &bs.HandlesFinancial,
		&availabilityTarget, &rpoMinutes, &rtoMinutes,
		&ownerName, &ownerEmail, &bs.CreatedAt, &bs.UpdatedAt,
		&bs.AssetCount,
	); err != nil {
		return bs, err
	}
	bs.Description = desc.String
	bs.Criticality = criticality.String
	bs.ComplianceScope = []string(complianceScope)
	if bs.ComplianceScope == nil {
		bs.ComplianceScope = []string{}
	}
	bs.AvailabilityTarget = availabilityTarget.Float64
	bs.RPOMinutes = int(rpoMinutes.Int64)
	bs.RTOMinutes = int(rtoMinutes.Int64)
	bs.OwnerName = ownerName.String
	bs.OwnerEmail = ownerEmail.String
	return bs, nil
}
