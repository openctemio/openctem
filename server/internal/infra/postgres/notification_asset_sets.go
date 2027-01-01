package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// assetSetSQL is true for a notice that stands for a list of assets
// (notification.IsAssetSet). One stored without its list is an asset set too:
// what it names cannot be checked, so only a reader without a data scope sees
// it.
const assetSetSQL = `(n.notification_type = '` + notification.TypeAssetDiscovered +
	`' AND n.resource_type = 'asset' AND n.resource_id IS NULL)`

// insertNoticeAssets stores the assets of a new asset-set notice.
func insertNoticeAssets(ctx context.Context, tx *sql.Tx, n *notification.Notification) error {
	links := n.Assets()
	ids := make([]string, len(links))
	exposed := make([]bool, len(links))
	review := make([]bool, len(links))
	edges := make([]string, len(links))
	for i, l := range links {
		ids[i], exposed[i], review[i], edges[i] = l.AssetID.String(), l.BecameExposed, l.ToReview, l.EdgeProvider
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO notification_assets (notification_id, asset_id, tenant_id, position, became_exposed, to_review, edge_provider)
		SELECT $1::uuid, u.asset_id::uuid, $2::uuid, u.pos, u.exposed, u.review, u.edge
		FROM unnest($3::text[], $4::boolean[], $5::boolean[], $6::text[])
		     WITH ORDINALITY AS u(asset_id, exposed, review, edge, pos)
		ON CONFLICT (notification_id, asset_id) DO NOTHING`,
		n.ID().String(), n.TenantID().String(), pq.Array(ids), pq.Array(exposed), pq.Array(review), pq.Array(edges)); err != nil {
		return fmt.Errorf("failed to store notification assets: %w", err)
	}
	return nil
}

// VisibleNoticeAssets returns the linked assets of the notices ids that scope
// may see.
func (r *NotificationRepository) VisibleNoticeAssets(
	ctx context.Context, tenantID shared.ID, ids []notification.ID, scope *shared.DataScope,
) (map[notification.ID][]notification.NoticeAsset, error) {
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = id.String()
	}
	args := []any{tenantID.String(), pq.Array(keys)}
	cond := ""
	if scope != nil {
		c, scopeArgs := filterspec.ScopeSQL("na.asset_id", scope, len(args)+1)
		cond = " AND " + c
		args = append(args, scopeArgs...)
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT na.notification_id, na.asset_id, na.became_exposed, na.to_review, na.edge_provider,
		       a.name, a.asset_type, COALESCE(a.exposure, '')
		FROM notification_assets na
		JOIN assets a ON a.id = na.asset_id AND a.tenant_id = na.tenant_id AND a.deleted_at IS NULL
		WHERE na.tenant_id = $1 AND na.notification_id = ANY($2::uuid[])`+cond+`
		ORDER BY na.notification_id, na.position`, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to read notification assets: %w", err)
	}
	defer rows.Close()
	out := make(map[notification.ID][]notification.NoticeAsset)
	for rows.Next() {
		var (
			id notification.ID
			a  notification.NoticeAsset
		)
		if err := rows.Scan(&id, &a.AssetID, &a.BecameExposed, &a.ToReview, &a.EdgeProvider,
			&a.Name, &a.Type, &a.Exposure); err != nil {
			return nil, fmt.Errorf("failed to scan notification asset: %w", err)
		}
		out[id] = append(out[id], a)
	}
	return out, rows.Err()
}

// AssetSetViewers groups the recipients of an asset-set notice by the linked
// assets each may see: owners all of them; administrators and full-data roles
// all but the private program assets hidden from them; everyone else the ones
// in their scope. The audience and preference rules are ListRecipients'.
func (r *NotificationRepository) AssetSetViewers(ctx context.Context, n *notification.Notification) ([]notification.AssetViewers, error) {
	// Every linked asset that still exists, in order (nil scope: no condition);
	// who sees which is decided by the query below.
	byNotice, err := r.VisibleNoticeAssets(ctx, n.TenantID(), []notification.ID{n.ID()}, nil)
	if err != nil {
		return nil, err
	}
	assets := byNotice[n.ID()]
	if len(assets) == 0 {
		return nil, nil
	}
	var audienceID *string
	if n.AudienceID() != nil {
		s := n.AudienceID().String()
		audienceID = &s
	}
	// $1 tenant, $2 audience, $3 audience_id, $4 type, $5 severity, $6 notice.
	hidden := `EXISTS (SELECT 1 FROM assets ph WHERE ph.id = l.asset_id AND ` +
		filterspec.HiddenAssetWhereExpr("m.user_id", "$1::uuid") + `)`
	query := `
		WITH links AS MATERIALIZED (
			SELECT na.asset_id, row_number() OVER (ORDER BY na.position) - 1 AS idx,
			       a.program_only AS restricted
			FROM notification_assets na
			JOIN assets a ON a.id = na.asset_id AND a.tenant_id = na.tenant_id AND a.deleted_at IS NULL
			WHERE na.tenant_id = $1::uuid AND na.notification_id = $6::uuid
		), members AS MATERIALIZED (
			SELECT tm.user_id,
			       EXISTS (SELECT 1 FROM v_user_effective_role ver
			               WHERE ver.user_id = tm.user_id AND ver.tenant_id = $1::uuid AND ver.role = 'owner') AS is_owner,
			       EXISTS (SELECT 1 FROM v_user_effective_role ver
			               WHERE ver.user_id = tm.user_id AND ver.tenant_id = $1::uuid AND ver.role = 'admin')
			       OR EXISTS (SELECT 1 FROM v_user_role_grants ur JOIN roles ro ON ro.id = ur.role_id
			                  WHERE ur.tenant_id = $1::uuid AND ur.user_id = tm.user_id AND ro.has_full_data_access = TRUE
			                    AND (ro.tenant_id IS NULL OR ro.tenant_id = ur.tenant_id)) AS is_full
			FROM tenant_members tm
			JOIN users pu ON pu.id = tm.user_id AND pu.status = 'active'
			LEFT JOIN notification_preferences np ON np.tenant_id = tm.tenant_id AND np.user_id = tm.user_id
			WHERE tm.tenant_id = $1::uuid
			  AND tm.status = 'active' AND (tm.expires_at IS NULL OR tm.expires_at > now())
			  AND (
				$2::text = 'all'
				OR ($2::text = 'user' AND tm.user_id = $3::uuid)
				OR ($2::text = 'group' AND tm.user_id IN (
					SELECT gm.user_id FROM group_members gm
					JOIN groups g ON g.id = gm.group_id
					WHERE g.id = $3::uuid AND g.tenant_id = $1::uuid AND g.is_active))
			  )
			  AND ` + preferenceFilter("$4::text", "$5::text") + `
		), seen AS (
			SELECT m.user_id, l.idx
			FROM members m CROSS JOIN links l
			WHERE m.is_owner OR (m.is_full AND NOT (l.restricted AND ` + hidden + `))
			UNION ALL
			SELECT m.user_id, l.idx
			FROM members m
			JOIN user_accessible_assets uaa ON uaa.tenant_id = $1::uuid AND uaa.user_id = m.user_id
			JOIN links l ON l.asset_id = uaa.asset_id
			WHERE NOT m.is_owner AND NOT m.is_full AND NOT (l.restricted AND ` + hidden + `)
		), per_user AS (
			SELECT user_id, string_agg(idx::text, ',' ORDER BY idx) AS visible FROM seen GROUP BY user_id
		)
		SELECT visible, array_agg(user_id::text) FROM per_user GROUP BY visible`
	rows, err := r.db.QueryContext(ctx, query,
		n.TenantID().String(), n.Audience(), audienceID, n.NotificationType(), n.Severity(), n.ID().String())
	if err != nil {
		return nil, fmt.Errorf("failed to list asset notice viewers: %w", err)
	}
	defer rows.Close()
	var out []notification.AssetViewers
	for rows.Next() {
		var (
			visible string
			users   pq.StringArray
		)
		if err := rows.Scan(&visible, &users); err != nil {
			return nil, fmt.Errorf("failed to scan asset notice viewers: %w", err)
		}
		v := notification.AssetViewers{}
		for _, s := range strings.Split(visible, ",") {
			idx, err := strconv.Atoi(s)
			if err != nil || idx < 0 || idx >= len(assets) {
				return nil, fmt.Errorf("asset notice viewers: bad index %q", s)
			}
			v.Assets = append(v.Assets, assets[idx])
		}
		for _, s := range users {
			id, err := shared.IDFromString(s)
			if err != nil {
				return nil, fmt.Errorf("asset notice viewers: %w", err)
			}
			v.UserIDs = append(v.UserIDs, id)
		}
		slices.SortFunc(v.UserIDs, func(a, b shared.ID) int { return strings.Compare(a.String(), b.String()) })
		out = append(out, v)
	}
	return out, rows.Err()
}
