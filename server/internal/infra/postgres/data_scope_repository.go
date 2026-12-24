package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/campaignaccess"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// DataScopeRepository answers the Layer 2 data-scope questions over
// user_accessible_assets (indexes: (user_id, asset_id), (tenant_id, user_id)).
// It implements datascope.Repository.
type DataScopeRepository struct {
	db *DB
}

// NewDataScopeRepository creates a DataScopeRepository.
func NewDataScopeRepository(db *DB) *DataScopeRepository {
	return &DataScopeRepository{db: db}
}

// HasFullDataRole reports whether the user holds a role with
// has_full_data_access in the tenant. Only an ACTIVE member with an ACTIVE
// account holds anything: a disabled or offboarded member never gets the
// bypass, whatever roles are still on file (member lifecycle, RFC-050).
func (r *DataScopeRepository) HasFullDataRole(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	var full bool
	err := r.db.QueryRowContext(ctx,
		`SELECT principal_is_active($1, $2) AND EXISTS (
			SELECT 1 FROM v_user_role_grants ur
			JOIN roles ro ON ro.id = ur.role_id
			WHERE ur.tenant_id = $1 AND ur.user_id = $2 AND ro.has_full_data_access = TRUE
			  AND (ro.tenant_id IS NULL OR ro.tenant_id = ur.tenant_id))`,
		tenantID.String(), userID.String()).Scan(&full)
	if err != nil {
		return false, fmt.Errorf("check full data role: %w", err)
	}
	return full, nil
}

// CountKeyAssets counts, per user, the live assets an API key of that user
// reads: the user's scope rows without the assets hidden from them, which is
// ScopeSQL for a restricted caller, and without those out of scope, which its
// lists leave out. A user without any has no entry.
func (r *DataScopeRepository) CountKeyAssets(ctx context.Context, tenantID shared.ID, userIDs []shared.ID) (map[shared.ID]int, error) {
	out := make(map[shared.ID]int, len(userIDs))
	if len(userIDs) == 0 {
		return out, nil
	}
	ids := make([]string, len(userIDs))
	for i, u := range userIDs {
		ids[i] = u.String()
	}
	//nolint:gosec // G202: fixed SQL, values bound
	rows, err := r.db.QueryContext(ctx, `
		SELECT uaa.user_id, count(*)
		FROM user_accessible_assets uaa
		JOIN assets a ON a.id = uaa.asset_id AND a.tenant_id = $1 AND a.deleted_at IS NULL
		  AND NOT out_of_scope_hides(a.out_of_scope_kind)
		WHERE uaa.tenant_id = $1 AND uaa.user_id = ANY($2::uuid[])
		  AND NOT EXISTS (SELECT 1 FROM assets ph WHERE ph.id = uaa.asset_id AND `+filterspec.HiddenAssetWhereExpr("uaa.user_id", "$1")+`)
		GROUP BY uaa.user_id`, tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("count key assets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("scan key assets: %w", err)
		}
		uid, err := shared.IDFromString(id)
		if err != nil {
			return nil, fmt.Errorf("scan key assets: %w", err)
		}
		out[uid] = n
	}
	return out, rows.Err()
}

// MayReadAssets reports whether the user is an active member with an active
// account, before the end of their membership, and holds a role of the tenant
// (directly or through a team) with the permission assets:read.
func (r *DataScopeRepository) MayReadAssets(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	var may bool
	err := r.db.QueryRowContext(ctx, `
		SELECT principal_is_active($1, $2)
		  AND EXISTS (SELECT 1 FROM tenant_members m
		              WHERE m.tenant_id = $1 AND m.user_id = $2 AND (m.expires_at IS NULL OR m.expires_at > now()))
		  AND EXISTS (SELECT 1 FROM v_user_role_grants ur
		              JOIN roles ro ON ro.id = ur.role_id AND (ro.tenant_id IS NULL OR ro.tenant_id = ur.tenant_id)
		              JOIN role_permissions rp ON rp.role_id = ro.id
		              JOIN permissions p ON p.id = rp.permission_id AND p.is_active
		              WHERE ur.tenant_id = $1 AND ur.user_id = $2 AND p.id = $3)`,
		tenantID.String(), userID.String(), permission.AssetsRead.String()).Scan(&may)
	if err != nil {
		return false, fmt.Errorf("check who may read assets: %w", err)
	}
	return may, nil
}

// AssetIDsInScope returns the subset of assetIDs the user has a scope row
// for and that are not hidden from them (private program assets).
func (r *DataScopeRepository) AssetIDsInScope(ctx context.Context, tenantID, userID shared.ID, assetIDs []shared.ID) ([]shared.ID, error) {
	if len(assetIDs) == 0 {
		return nil, nil
	}
	ids := make([]string, len(assetIDs))
	for i, id := range assetIDs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT asset_id FROM user_accessible_assets
		 WHERE user_id = $1 AND tenant_id = $2 AND asset_id = ANY($3::uuid[])
		   AND `+notHiddenCond("user_accessible_assets.asset_id", 1, 2),
		userID.String(), tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("list in-scope assets: %w", err)
	}
	defer rows.Close()
	out := make([]shared.ID, 0, len(assetIDs))
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan in-scope asset: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// FindingIDsInScope returns the subset of findingIDs (in the tenant) whose
// asset the user has a scope row for, or that are assigned to the user (the
// assignee sees the finding, never on an asset hidden from them).
func (r *DataScopeRepository) FindingIDsInScope(ctx context.Context, tenantID, userID shared.ID, findingIDs []shared.ID) ([]shared.ID, error) {
	if len(findingIDs) == 0 {
		return nil, nil
	}
	ids := make([]string, len(findingIDs))
	for i, id := range findingIDs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT f.id FROM findings f
		 WHERE f.tenant_id = $2 AND f.id = ANY($3::uuid[])
		   AND (f.asset_id IN (SELECT uaa.asset_id FROM user_accessible_assets uaa
		                       WHERE uaa.user_id = $1 AND uaa.tenant_id = $2)
		        OR f.assigned_to = $1)
		   AND `+notHiddenCond("f.asset_id", 1, 2),
		userID.String(), tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("list in-scope findings: %w", err)
	}
	defer rows.Close()
	out := make([]shared.ID, 0, len(findingIDs))
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan in-scope finding: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// AssetIDsInTenant returns the subset of assetIDs that are live assets of
// the tenant.
func (r *DataScopeRepository) AssetIDsInTenant(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) ([]shared.ID, error) {
	if len(assetIDs) == 0 {
		return nil, nil
	}
	ids := make([]string, len(assetIDs))
	for i, id := range assetIDs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT id FROM assets
		 WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND deleted_at IS NULL`,
		tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("list tenant assets: %w", err)
	}
	defer rows.Close()
	out := make([]shared.ID, 0, len(assetIDs))
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan tenant asset: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// FindingAssetID returns the asset of a finding in the tenant.
func (r *DataScopeRepository) FindingAssetID(ctx context.Context, tenantID, findingID shared.ID) (shared.ID, error) {
	var assetID sql.NullString
	err := r.db.QueryRowContext(ctx,
		`SELECT asset_id::text FROM findings WHERE id = $1 AND tenant_id = $2`,
		findingID.String(), tenantID.String()).Scan(&assetID)
	if errors.Is(err, sql.ErrNoRows) {
		return shared.ID{}, shared.ErrNotFound
	}
	if err != nil {
		return shared.ID{}, fmt.Errorf("lookup finding asset: %w", err)
	}
	if !assetID.Valid {
		// A finding with no inventory asset is in nobody's asset scope.
		return shared.ID{}, nil
	}
	return shared.IDFromString(assetID.String)
}

// sqlTrue is the predicate an unrestricted (nil) data scope adds.
const sqlTrue = "TRUE"

// sqlFalse is the SQL predicate that admits no row.
const sqlFalse = "FALSE"

// dataScopeCond returns the SQL predicate "assetExpr is in the data scope"
// with its two arguments appended to args, numbered after the existing ones.
// A nil scope returns "TRUE" and leaves args unchanged.
//
// Every scoped read builds its predicate here, so the rule (and its use of the
// (user_id, asset_id) index) is written once.
func dataScopeCond(assetExpr string, scope *shared.DataScope, args []any) (string, []any) {
	if scope == nil {
		return sqlTrue, args
	}
	cond, scopeArgs := dataScopeCondAt(assetExpr, scope, len(args)+1)
	return cond, append(args, scopeArgs...)
}

// taskViewScopeCond is dataScopeCond for the task reads: a restricted
// caller also sees the findings of the live tasks they own
// (filterspec.TaskViewScopeSQL). findingExpr is the finding id column.
func taskViewScopeCond(assetExpr, findingExpr string, scope *shared.DataScope, args []any) (string, []any) {
	if scope == nil {
		return sqlTrue, args
	}
	cond, scopeArgs := filterspec.TaskViewScopeSQL(assetExpr, findingExpr, scope, len(args)+1)
	return cond, append(args, scopeArgs...)
}

// pairInScopeCond is dataScopeCond for a row that links two assets (a
// relationship, a suggestion): both ends must be in the scope, because the
// row names the other asset. A nil scope returns "TRUE" and leaves args
// unchanged.
func pairInScopeCond(sourceExpr, targetExpr string, scope *shared.DataScope, args []any) (string, []any) {
	if scope == nil {
		return sqlTrue, args
	}
	src, scopeArgs := dataScopeCondAt(sourceExpr, scope, len(args)+1)
	dst, _ := dataScopeCondAt(targetExpr, scope, len(args)+1)
	return "(" + src + " AND " + dst + ")", append(args, scopeArgs...)
}

// dataScopeCondAt is dataScopeCond for builders that number their own
// placeholders: the predicate uses $first and $first+1, and the two
// arguments are returned for the caller to append. scope must not be nil.
// A restricted scope admits the user's scope rows; both kinds leave out
// the assets hidden from the user (private program assets).
func dataScopeCondAt(assetExpr string, scope *shared.DataScope, first int) (string, []any) {
	return filterspec.ScopeSQL(assetExpr, scope, first)
}

// FindingIDsOwnedViaTask returns the subset of findingIDs (in the tenant)
// that are active primary members of a live task the user owns, directly or
// through a team they are an active member of, and whose asset is not hidden
// from the user (filterspec.TaskOwnerFindingSQL). Pentest findings are never
// returned: the campaign membership rule decides those.
func (r *DataScopeRepository) FindingIDsOwnedViaTask(ctx context.Context, tenantID, userID shared.ID, findingIDs []shared.ID) ([]shared.ID, error) {
	if len(findingIDs) == 0 {
		return nil, nil
	}
	ids := make([]string, len(findingIDs))
	for i, id := range findingIDs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT f.id FROM findings f
		 WHERE f.tenant_id = $2 AND f.id = ANY($3::uuid[]) AND f.source <> 'pentest'
		   AND `+filterspec.TaskOwnerFindingSQL("f.id", 1, 2)+`
		   AND `+notHiddenCond("f.asset_id", 1, 2),
		userID.String(), tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("list task-owned findings: %w", err)
	}
	defer rows.Close()
	out := make([]shared.ID, 0, len(findingIDs))
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan task-owned finding: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// FindingPentestAccess reports whether a finding is a pentest finding, the
// user's role in its campaign and whether the finding was published to the
// campaign client, in one query. A user id that is not a uuid has no role.
func (r *DataScopeRepository) FindingPentestAccess(ctx context.Context, tenantID, findingID shared.ID, userID string) (datascope.PentestFindingAccess, error) {
	var (
		source, status string
		campaign       sql.NullString
		role           sql.NullString
		published      bool
	)
	var uid any
	if _, err := shared.IDFromString(userID); err == nil {
		uid = userID
	}
	err := r.db.QueryRowContext(ctx,
		`SELECT f.source, f.status, f.pentest_campaign_id::text,
		        `+campaignaccess.RoleSQL("f.tenant_id", "f.pentest_campaign_id", "$3::uuid")+`,
		        `+campaignaccess.PublishedToClientSQL("f")+`
		 FROM findings f WHERE f.id = $1 AND f.tenant_id = $2`,
		findingID.String(), tenantID.String(), uid).Scan(&source, &status, &campaign, &role, &published)
	if errors.Is(err, sql.ErrNoRows) {
		return datascope.PentestFindingAccess{}, nil
	}
	if err != nil {
		return datascope.PentestFindingAccess{}, fmt.Errorf("lookup finding campaign access: %w", err)
	}
	return datascope.PentestFindingAccess{
		Found:             true,
		Pentest:           source == string(vulnerability.FindingSourcePentest),
		HasCampaign:       campaign.Valid,
		Status:            status,
		Role:              role.String,
		PublishedToClient: published,
	}, nil
}

var _ datascope.PentestAccessReader = (*DataScopeRepository)(nil)
