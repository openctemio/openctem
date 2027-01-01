package postgres

// The owner chain "Assign to owners" follows: primary user, secondary user,
// owning team (docs/architecture/asset-ownership.md, "Finding auto-assign").

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// GetAssigneeChainsByAssetIDs implements accesscontrol.Repository. One row per
// asset and owner kind (the earliest named one, and whether there are more): a user owner counts only as
// an active member of the tenant, a group owner only as an active group of
// the tenant. Assets of another tenant return nothing.
func (r *AccessControlRepository) GetAssigneeChainsByAssetIDs(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (map[shared.ID]accesscontrol.AssigneeChain, error) {
	result := make(map[shared.ID]accesscontrol.AssigneeChain, len(assetIDs))
	if len(assetIDs) == 0 {
		return result, nil
	}
	ids := make([]string, len(assetIDs))
	for i, id := range assetIDs {
		ids[i] = id.String()
	}

	const query = `
		SELECT DISTINCT ON (ao.asset_id, ao.ownership_type, ao.user_id IS NULL)
			ao.asset_id::text, COALESCE(ao.ownership_type, ''), ao.user_id::text, ao.group_id::text,
			count(*) OVER (PARTITION BY ao.asset_id, ao.ownership_type, ao.user_id IS NULL) > 1
		FROM asset_owners ao
		JOIN assets a ON a.id = ao.asset_id AND a.tenant_id = $2
		LEFT JOIN tenant_members tm ON tm.user_id = ao.user_id AND tm.tenant_id = $2 AND tm.status = 'active'
		LEFT JOIN groups g ON g.id = ao.group_id AND g.tenant_id = $2 AND g.is_active
		WHERE ao.asset_id = ANY($1::uuid[])
		  AND ao.ownership_type IN ` + responsibleOwnerTypesSQL + `
		  AND ((ao.user_id IS NOT NULL AND tm.user_id IS NOT NULL)
		    OR (ao.user_id IS NULL AND g.id IS NOT NULL))
		ORDER BY ao.asset_id, ao.ownership_type, ao.user_id IS NULL, ao.assigned_at, ao.id`

	rows, err := r.db.QueryContext(ctx, query, pq.Array(ids), tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to get asset owner chains: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var assetStr, kind string
		var userStr, groupStr *string
		var several bool
		if err := rows.Scan(&assetStr, &kind, &userStr, &groupStr, &several); err != nil {
			return nil, fmt.Errorf("failed to scan asset owner chain: %w", err)
		}
		assetID, err := shared.IDFromString(assetStr)
		if err != nil {
			return nil, fmt.Errorf("failed to parse asset ID: %w", err)
		}
		c := result[assetID]
		primary := kind == string(accesscontrol.OwnershipPrimary)
		switch {
		case userStr != nil:
			id, err := shared.IDFromString(*userStr)
			if err != nil {
				return nil, fmt.Errorf("failed to parse user ID: %w", err)
			}
			if primary {
				c.PrimaryUser, c.Several.PrimaryUser = &id, several
			} else {
				c.SecondaryUser, c.Several.SecondaryUser = &id, several
			}
		case groupStr != nil:
			id, err := shared.IDFromString(*groupStr)
			if err != nil {
				return nil, fmt.Errorf("failed to parse group ID: %w", err)
			}
			if primary {
				c.PrimaryGroup, c.Several.PrimaryGroup = &id, several
			} else {
				c.SecondaryGroup, c.Several.SecondaryGroup = &id, several
			}
		}
		result[assetID] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate asset owner chains: %w", err)
	}
	return result, nil
}
