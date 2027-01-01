package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/businessunit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// BusinessUnitRepository implements businessunit.Repository.
type BusinessUnitRepository struct {
	db *DB
	// maxLiveFindings is how many findings an organization may have for its
	// units to be counted live while the dashboard facts are not built.
	maxLiveFindings int
}

const maxLiveUnitFindings = 50_000

// NewBusinessUnitRepository creates a new repository.
func NewBusinessUnitRepository(db *DB) *BusinessUnitRepository {
	return &BusinessUnitRepository{db: db, maxLiveFindings: maxLiveUnitFindings}
}

const buSelectCols = `id, tenant_id, name, description, owner_name, owner_email,
	criticality, risk_tolerance, parent_id,
	asset_count, finding_count, avg_risk_score, critical_finding_count,
	tags, created_at, updated_at`

// scanBU reads one row of buSelectCols, and the columns after them into extra.
func (r *BusinessUnitRepository) scanBU(scan func(dest ...any) error, extra ...any) (*businessunit.BusinessUnit, error) {
	var (
		id, tenantID                        string
		name, desc                          string
		ownerName, ownerEmail               sql.NullString
		criticality, riskTolerance          string
		parentID                            sql.NullString
		assetCount, findingCount, critCount int
		avgRisk                             float64
		tags                                pq.StringArray
		createdAt, updatedAt                time.Time
	)
	err := scanNullAsZero(scanFunc(scan), append([]any{&id, &tenantID, &name, &desc, &ownerName, &ownerEmail,
		&criticality, &riskTolerance, &parentID,
		&assetCount, &findingCount, &avgRisk, &critCount,
		&tags, &createdAt, &updatedAt}, extra...)...)
	if err != nil {
		return nil, err
	}
	pid, _ := shared.IDFromString(id)
	ptid, _ := shared.IDFromString(tenantID)
	var parent *shared.ID
	if parentID.Valid && parentID.String != "" {
		if pp, perr := shared.IDFromString(parentID.String); perr == nil {
			parent = &pp
		}
	}
	return businessunit.ReconstituteBusinessUnit(
		pid, ptid, name, desc, ownerName.String, ownerEmail.String,
		businessunit.Criticality(criticality), businessunit.RiskTolerance(riskTolerance), parent,
		assetCount, findingCount, avgRisk, critCount,
		[]string(tags), createdAt, updatedAt,
	), nil
}

func (r *BusinessUnitRepository) Create(ctx context.Context, bu *businessunit.BusinessUnit) error {
	query := `INSERT INTO business_units
		(id, tenant_id, name, description, owner_name, owner_email,
		 criticality, risk_tolerance, parent_id, tags, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`
	_, err := r.db.ExecContext(ctx, query,
		bu.ID().String(), bu.TenantID().String(), bu.Name(), bu.Description(),
		bu.OwnerName(), bu.OwnerEmail(),
		bu.Criticality().String(), bu.RiskTolerance().String(), nullableID(bu.ParentID()),
		pq.StringArray(bu.Tags()), bu.CreatedAt(), bu.UpdatedAt())
	if err != nil {
		return fmt.Errorf("failed to create business unit: %w", err)
	}
	return nil
}

func (r *BusinessUnitRepository) GetByID(ctx context.Context, tenantID, id shared.ID) (*businessunit.BusinessUnit, error) {
	query := "SELECT " + buSelectCols + " FROM business_units WHERE tenant_id = $1 AND id = $2"
	bu, err := r.scanBU(r.db.QueryRowContext(ctx, query, tenantID.String(), id.String()).Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, businessunit.ErrNotFound
		}
		return nil, fmt.Errorf("failed to get business unit: %w", err)
	}
	return bu, nil
}

func (r *BusinessUnitRepository) Update(ctx context.Context, bu *businessunit.BusinessUnit) error {
	query := `UPDATE business_units SET name=$3, description=$4, owner_name=$5, owner_email=$6,
		criticality=$7, risk_tolerance=$8, parent_id=$9,
		asset_count=$10, finding_count=$11, avg_risk_score=$12, critical_finding_count=$13,
		tags=$14, updated_at=$15 WHERE tenant_id=$1 AND id=$2`
	_, err := r.db.ExecContext(ctx, query,
		bu.TenantID().String(), bu.ID().String(),
		bu.Name(), bu.Description(), bu.OwnerName(), bu.OwnerEmail(),
		bu.Criticality().String(), bu.RiskTolerance().String(), nullableID(bu.ParentID()),
		bu.AssetCount(), bu.FindingCount(), bu.AvgRiskScore(), bu.CriticalFindingCount(),
		pq.StringArray(bu.Tags()), bu.UpdatedAt())
	if err != nil {
		return fmt.Errorf("failed to update business unit: %w", err)
	}
	return nil
}

func (r *BusinessUnitRepository) Delete(ctx context.Context, tenantID, id shared.ID) error {
	res, err := r.db.ExecContext(ctx, "DELETE FROM business_units WHERE tenant_id = $1 AND id = $2",
		tenantID.String(), id.String())
	if err != nil {
		return fmt.Errorf("failed to delete business unit: %w", err)
	}
	return deletedOne(res, "business unit")
}

func (r *BusinessUnitRepository) List(ctx context.Context, filter businessunit.Filter, page pagination.Pagination) (pagination.Result[*businessunit.BusinessUnit], error) {
	where := "WHERE 1=1"
	args := []any{}
	argIdx := 1
	if filter.TenantID != nil {
		where += fmt.Sprintf(" AND tenant_id = $%d", argIdx)
		args = append(args, filter.TenantID.String())
		argIdx++
	}
	if filter.Search != nil && *filter.Search != "" {
		where += fmt.Sprintf(" AND (name ILIKE $%d OR description ILIKE $%d)", argIdx, argIdx)
		// Escape LIKE special characters to prevent wildcard injection
		escaped := strings.NewReplacer("%", "\\%", "_", "\\_").Replace(*filter.Search)
		args = append(args, "%"+escaped+"%")
		argIdx++
	}
	if len(filter.IDs) > 0 {
		ids := make([]string, len(filter.IDs))
		for i, id := range filter.IDs {
			ids[i] = id.String()
		}
		where += fmt.Sprintf(" AND id = ANY($%d::uuid[])", argIdx)
		args = append(args, pq.Array(ids))
		argIdx++
	}
	if filter.ParentID != nil {
		where += fmt.Sprintf(" AND parent_id = $%d", argIdx)
		args = append(args, filter.ParentID.String())
		argIdx++
	}
	// A restricted reader lists, counts and finds only the units visible to
	// them (filterspec visibility.go); the total is over those units only.
	if filter.DataScope.Restricted() {
		cond, scopeArgs := filterspec.BusinessUnitVisibleSQL("business_units.id", filter.DataScope, argIdx)
		where += " AND " + cond
		args = append(args, scopeArgs...)
	}
	// The page carries the total, so what the reader may see is worked out once.
	var total int
	query := "SELECT " + buSelectCols + ", COUNT(*) OVER () FROM business_units " + where +
		" ORDER BY name" + fmt.Sprintf(" LIMIT %d OFFSET %d", page.PerPage, (page.Page-1)*page.PerPage)
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return pagination.Result[*businessunit.BusinessUnit]{}, fmt.Errorf("failed to list: %w", err)
	}
	defer rows.Close()
	items := make([]*businessunit.BusinessUnit, 0)
	for rows.Next() {
		bu, err := r.scanBU(rows.Scan, &total)
		if err != nil {
			return pagination.Result[*businessunit.BusinessUnit]{}, err
		}
		items = append(items, bu)
	}
	if err := rows.Err(); err != nil {
		return pagination.Result[*businessunit.BusinessUnit]{}, err
	}
	// A page past the last one has no row to carry the total.
	if len(items) == 0 && page.Page > 1 {
		if err := r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM business_units "+where, args...).Scan(&total); err != nil {
			return pagination.Result[*businessunit.BusinessUnit]{}, fmt.Errorf("failed to count: %w", err)
		}
	}
	return pagination.NewResult(items, int64(total), page), nil
}

func (r *BusinessUnitRepository) AddAsset(ctx context.Context, tenantID, buID, assetID shared.ID) error {
	// Only link the asset if it belongs to this tenant — defense-in-depth on
	// top of the service-layer check, so the link table can never reference a
	// foreign asset even if a caller bypasses the service.
	query := `INSERT INTO business_unit_assets (id, tenant_id, business_unit_id, asset_id, created_at)
		SELECT $1, $2, $3, $4, NOW()
		WHERE EXISTS (SELECT 1 FROM assets WHERE id = $4 AND tenant_id = $2 AND deleted_at IS NULL)
		ON CONFLICT DO NOTHING`
	_, err := r.db.ExecContext(ctx, query, shared.NewID().String(), tenantID.String(), buID.String(), assetID.String())
	return err
}

// unitMembersSQL is every asset a unit reaches, each once per unit: those
// added to it and those of the asset groups linked to it. $1 is the tenant,
// cond a further condition on the member row bua. To take the members of some
// assets only, put memberOfSQL there instead of joining: a join condition does
// not reach the group half of the view, which is then built once per asset
// when the planner expects few of them.
func unitMembersSQL(cond string) string {
	return `(SELECT DISTINCT bua.tenant_id, bua.business_unit_id, bua.asset_id FROM business_unit_members bua WHERE bua.tenant_id = $1` + cond + `)`
}

// memberOfSQL limits unitMembersSQL to the assets of a query returning ids.
func memberOfSQL(assetIDs string) string {
	return ` AND bua.asset_id = ANY(ARRAY(` + assetIDs + `))`
}

// scopedMemberSQL limits unitMembersSQL to the assets in scope, with
// placeholders from $first (nil scope: no limit).
func scopedMemberSQL(scope *shared.DataScope, first int) (string, []any) {
	switch {
	case scope == nil:
		return "", nil
	case !scope.Restricted(): // nearly every asset: a list would be long
		cond, args := dataScopeCondAt("bua.asset_id", scope, first)
		return " AND " + cond, args
	}
	cond, args := dataScopeCondAt("v.id", scope, first)
	return memberOfSQL(`SELECT v.id FROM assets v WHERE v.tenant_id = $1 AND ` + cond), args
}

// RecalculateCounts refreshes the cached rollup counters for a business unit
// from its current membership (asset_count, finding_count, critical_finding_count,
// avg_risk_score).
func (r *BusinessUnitRepository) RecalculateCounts(ctx context.Context, tenantID, buID shared.ID) error {
	query := `
		UPDATE business_units SET
			asset_count = (
				SELECT COUNT(*) FROM business_unit_assets
				WHERE business_unit_id = $2 AND tenant_id = $1
			),
			finding_count = COALESCE((
				SELECT COUNT(*) FROM findings f
				JOIN business_unit_assets bua ON bua.asset_id = f.asset_id
				WHERE bua.business_unit_id = $2 AND bua.tenant_id = $1 AND f.tenant_id = $1 AND NOT f.branch_only
				  AND ` + vulnerability.OpenStatusSQL("f.status") + ` AND ` + vulnerability.NotHeldSQL("f.verification_state") + `
			), 0),
			critical_finding_count = COALESCE((
				SELECT COUNT(*) FROM findings f
				JOIN business_unit_assets bua ON bua.asset_id = f.asset_id
				WHERE bua.business_unit_id = $2 AND bua.tenant_id = $1 AND f.tenant_id = $1 AND NOT f.branch_only AND f.severity = 'critical'
				  AND ` + vulnerability.OpenStatusSQL("f.status") + ` AND ` + vulnerability.NotHeldSQL("f.verification_state") + `
			), 0),
			avg_risk_score = COALESCE((
				SELECT AVG(a.risk_score) FROM business_unit_assets bua
				JOIN assets a ON a.id = bua.asset_id
				WHERE bua.business_unit_id = $2 AND bua.tenant_id = $1
			), 0),
			updated_at = NOW()
		WHERE tenant_id = $1 AND id = $2
	`
	if _, err := r.db.ExecContext(ctx, query, tenantID.String(), buID.String()); err != nil {
		return fmt.Errorf("recalculate business unit counts: %w", err)
	}
	return nil
}

// ScopedStats counts the assets of the given units and averages their risk
// now, over the assets in scope (nil scope: every asset of the unit, those of
// its asset groups included). The counters stored on business_units are never
// shown: they cover the assets added directly only.
func (r *BusinessUnitRepository) ScopedStats(ctx context.Context, tenantID shared.ID, buIDs []shared.ID, scope *shared.DataScope) (map[shared.ID]businessunit.Stats, error) {
	out := make(map[shared.ID]businessunit.Stats, len(buIDs))
	if len(buIDs) == 0 {
		return out, nil
	}
	for _, id := range buIDs {
		out[id] = businessunit.Stats{}
	}
	cond, scopeArgs := scopedMemberSQL(scope, 3)
	args := append([]any{tenantID.String(), pq.Array(sharedIDStrings(buIDs))}, scopeArgs...)
	//nolint:gosec // G202: fixed SQL fragments and numbered placeholders only
	rows, err := r.db.QueryContext(ctx, `
		SELECT bua.business_unit_id, COUNT(*), COALESCE(AVG(a.risk_score), 0)
		  FROM `+unitMembersSQL(` AND bua.business_unit_id = ANY($2::uuid[])`+cond)+` bua
		  JOIN assets a ON a.id = bua.asset_id AND a.tenant_id = $1 AND a.deleted_at IS NULL`+programAssetExcl(ctx, "a.")+`
		 GROUP BY bua.business_unit_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("scoped business unit stats: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var raw string
		var st businessunit.Stats
		if err := rows.Scan(&raw, &st.AssetCount, &st.AvgRiskScore); err != nil {
			return nil, err
		}
		id, perr := shared.IDFromString(raw)
		if perr != nil {
			return nil, perr
		}
		out[id] = st
	}
	return out, rows.Err()
}

// ScopedFindingCounts counts the open findings of the given units over the
// assets in scope, from the dashboard facts: per asset and not per finding, so
// a unit with millions of findings costs what its assets cost, and the numbers
// are the dashboards'. Before the facts are built a small organization is
// counted live by the same rules; for a larger one counted is false.
func (r *BusinessUnitRepository) ScopedFindingCounts(ctx context.Context, tenantID shared.ID, buIDs []shared.ID, scope *shared.DataScope) (counts map[shared.ID]businessunit.FindingCounts, counted bool, err error) {
	out := make(map[shared.ID]businessunit.FindingCounts, len(buIDs))
	if len(buIDs) == 0 {
		return out, true, nil
	}
	var built, small bool
	if err := r.db.QueryRowContext(ctx, `SELECT s.built, CASE WHEN s.built THEN false
		ELSE NOT EXISTS (SELECT 1 FROM findings WHERE tenant_id = $1 OFFSET $2) END
		FROM (SELECT `+factsBuiltSQL+` AS built) s`,
		tenantID.String(), r.maxLiveFindings).Scan(&built, &small); err != nil {
		return nil, false, fmt.Errorf("read dashboard fact status: %w", err)
	}
	if !built && !small {
		return out, false, nil
	}
	for _, id := range buIDs {
		out[id] = businessunit.FindingCounts{}
	}
	cond, scopeArgs := scopedMemberSQL(scope, 3)
	args := append([]any{tenantID.String(), pq.Array(sharedIDStrings(buIDs))}, scopeArgs...)
	members := unitMembersSQL(` AND bua.business_unit_id = ANY($2::uuid[])`+cond) + ` bua
		  JOIN assets a ON a.id = bua.asset_id AND a.tenant_id = $1 AND a.deleted_at IS NULL` + programAssetExcl(ctx, "a.")
	query := `
		SELECT bua.business_unit_id, SUM(s.finding_count), COALESCE(SUM(s.finding_count) FILTER (WHERE s.severity = 'critical'), 0),
		       COALESCE(SUM(s.finding_count) FILTER (WHERE ` + vulnerability.InformationalSQL("s.severity", "s.priority_class") + `), 0)
		  FROM ` + members + `
		  JOIN dash_asset_state s ON s.tenant_id = $1 AND s.asset_id = bua.asset_id AND s.lens = 'open' AND ` + factViewerCond(ctx, "s", "$1", scope) + `
		 GROUP BY 1`
	if !built {
		query = `
		SELECT bua.business_unit_id, COUNT(*), COUNT(*) FILTER (WHERE f.severity = 'critical'),
		       COUNT(*) FILTER (WHERE ` + vulnerability.InformationalSQL("f.severity", "f.priority_class") + `)
		  FROM ` + members + `
		  JOIN findings f ON f.asset_id = bua.asset_id AND f.tenant_id = $1 AND NOT f.branch_only AND NOT f.asset_out_of_scope
		   AND ` + vulnerability.OpenStatusSQL("f.status") + ` AND ` + vulnerability.NotHeldSQL("f.verification_state") + notComplianceExcl("f") + `
		   AND ` + findingViewerCond(ctx, "f", "$1", scope) + `
		 GROUP BY 1`
	}
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, fmt.Errorf("count the findings of business units: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var raw string
		var c businessunit.FindingCounts
		if err := rows.Scan(&raw, &c.Open, &c.Critical, &c.Informational); err != nil {
			return nil, false, fmt.Errorf("count the findings of business units: %w", err)
		}
		id, err := shared.IDFromString(raw)
		if err != nil {
			return nil, false, fmt.Errorf("count the findings of business units: %w", err)
		}
		out[id] = c
	}
	return out, true, rows.Err()
}

func (r *BusinessUnitRepository) RemoveAsset(ctx context.Context, tenantID, buID, assetID shared.ID) error {
	_, err := r.db.ExecContext(ctx,
		"DELETE FROM business_unit_assets WHERE tenant_id = $1 AND business_unit_id = $2 AND asset_id = $3",
		tenantID.String(), buID.String(), assetID.String())
	return err
}

// ListAssetIDs returns every asset the unit reaches, each once: those added to
// it and those of the asset groups linked to it. Who may change the unit is
// decided on this list.
func (r *BusinessUnitRepository) ListAssetIDs(ctx context.Context, tenantID, buID shared.ID) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx,
		"SELECT DISTINCT asset_id FROM business_unit_members WHERE tenant_id = $1 AND business_unit_id = $2",
		tenantID.String(), buID.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []shared.ID
	for rows.Next() {
		var idStr string
		if err := rows.Scan(&idStr); err != nil {
			return nil, err
		}
		id, _ := shared.IDFromString(idStr)
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
