package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// GroupBreakdown counts all members of a group by asset type and their open
// findings by severity, over what the reader may see. The members are those
// of GetGroupAssets and the findings those of the group's finding count
// (groupFindingCounts), so the parts add up to the group's figures at any
// size of group.
func (r *AssetGroupRepository) GroupBreakdown(ctx context.Context, tenantID, groupID shared.ID, scope *shared.DataScope) (assetgroup.Breakdown, error) {
	out := assetgroup.Breakdown{AssetsByType: map[string]int64{}, FindingsBySeverity: map[string]int64{}}

	scopeCond, args := dataScopeCond("a.id", scope, []any{groupID.String(), tenantID.String()})
	//nolint:gosec // G202: fixed SQL fragments and numbered placeholders only
	err := r.countByKey(ctx, out.AssetsByType, `
		SELECT a.asset_type, COUNT(*) FROM `+groupMembersFrom+`
		WHERE agm.asset_group_id = $1 AND mg.tenant_id = $2 AND `+scopeCond+`
		GROUP BY a.asset_type`, args...)
	if err != nil {
		return out, fmt.Errorf("count group members by type: %w", err)
	}

	built, err := r.factsBuilt(ctx, tenantID.String())
	if err != nil {
		return out, err
	}
	scopeCond, args = dataScopeCond("agm.asset_id", scope, []any{tenantID.String(), groupID.String()})
	//nolint:gosec // G202: fixed SQL fragments and numbered placeholders only
	query := `
		SELECT f.severity, COUNT(*)
		FROM asset_group_members agm
		JOIN asset_groups mg ON mg.id = agm.asset_group_id AND mg.tenant_id = $1
		JOIN findings f ON f.asset_id = agm.asset_id AND f.tenant_id = $1 AND NOT f.branch_only AND NOT f.asset_out_of_scope
			AND ` + vulnerability.OpenStatusSQL("f.status") + ` AND ` + vulnerability.NotHeldSQL("f.verification_state") + `
		WHERE agm.asset_group_id = $2 AND ` + scopeCond + ` AND ` + findingViewerCond(ctx, "f", "$1", scope) + `
		GROUP BY f.severity`
	if built {
		//nolint:gosec // G202: fixed SQL fragments and numbered placeholders only
		query = `
		SELECT s.severity, SUM(s.finding_count)
		FROM asset_group_members agm
		JOIN asset_groups mg ON mg.id = agm.asset_group_id AND mg.tenant_id = $1
		JOIN assets a ON a.id = agm.asset_id AND a.tenant_id = $1 AND a.deleted_at IS NULL AND NOT a.program_only
		JOIN dash_asset_state s ON s.tenant_id = $1 AND s.asset_id = agm.asset_id AND s.lens = 'open'
		WHERE agm.asset_group_id = $2 AND ` + scopeCond + ` AND ` + factViewerCond(ctx, "s", "$1", scope) + `
		GROUP BY s.severity`
	}
	if err := r.countByKey(ctx, out.FindingsBySeverity, query, args...); err != nil {
		return out, fmt.Errorf("count group findings by severity: %w", err)
	}
	return out, nil
}

// countByKey adds the (key, count) rows of query to into.
func (r *AssetGroupRepository) countByKey(ctx context.Context, into map[string]int64, query string, args ...any) error {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			key sql.NullString
			n   int64
		)
		if err := rows.Scan(&key, &n); err != nil {
			return err
		}
		into[key.String] += n
	}
	return rows.Err()
}
