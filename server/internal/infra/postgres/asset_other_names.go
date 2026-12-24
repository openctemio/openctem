package postgres

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ scopeapp.OtherNameReader = (*AttributionRepository)(nil)

// recordedNameDiffers is the predicate of idx_assets_recorded_name: the host
// name an asset records is not its name.
const recordedNameDiffers = `(rtrim(lower(properties->>'hostname'), '.') <> rtrim(lower(name), '.')
	OR rtrim(lower(properties->>'fqdn'), '.') <> rtrim(lower(name), '.'))`

// otherNamesSQL selects (asset_id, n, kind, raw) all other names of the assets
// of tenant $1, n the host and raw the name in lower case: former names (idx_asset_state_history_renamed), names of
// merged assets, and recorded host names (idx_assets_recorded_name).
var otherNamesSQL = `
	SELECT asset_id, ` + assetHostSQL("h") + ` AS n, 'former' AS kind, lower(h.name) AS raw
	  FROM (SELECT asset_id, old_value AS name FROM asset_state_history WHERE tenant_id = $1 AND change_type = 'renamed') h
	UNION ALL
	SELECT asset_id, ` + assetHostSQL("m") + `, 'merged', lower(m.name)
	  FROM (SELECT al.asset_id, v.name FROM asset_aliases al
	         CROSS JOIN LATERAL (VALUES (al.alias_name::text), (al.snapshot->'properties'->>'hostname'), (al.snapshot->'properties'->>'fqdn')) v(name)
	         WHERE al.tenant_id = $1) m
	UNION ALL
	SELECT r.id, rtrim(lower(v.name), '.'), 'recorded', lower(v.name)
	  FROM (SELECT id, properties FROM assets WHERE tenant_id = $1 AND deleted_at IS NULL AND ` + recordedNameDiffers + `) r
	 CROSS JOIN LATERAL (VALUES (r.properties->>'hostname'), (r.properties->>'fqdn')) v(name)`

// OtherNames returns the other names of the tenant's live assets that are now
// called one of names: former names, names of assets merged into them (with the
// host name those recorded), and the host name they record. For exclusions only.
// names are in lower case without a trailing dot (see RecordedAddresses).
func (r *AttributionRepository) OtherNames(ctx context.Context, tenantID shared.ID, names []string) ([]scopedom.OtherName, error) {
	if len(names) == 0 {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		WITH a AS MATERIALIZED (
			SELECT id, name, properties->>'hostname' AS hostname, properties->>'fqdn' AS fqdn FROM assets
			 WHERE tenant_id = $1 AND deleted_at IS NULL AND name = ANY($2::text[])
			UNION ALL
			SELECT id, name, properties->>'hostname', properties->>'fqdn' FROM assets
			 WHERE tenant_id = $1 AND deleted_at IS NULL AND name <> rtrim(lower(name), '.') AND rtrim(lower(name), '.') = ANY($2::text[]))
		SELECT o.asset, o.name, o.kind FROM (
			SELECT a.name AS asset, h.old_value AS name, 'former' AS kind
			  FROM a JOIN asset_state_history h ON h.tenant_id = $1 AND h.asset_id = a.id AND h.change_type = 'renamed'
			UNION ALL
			SELECT a.name, v.name, 'merged'
			  FROM a JOIN asset_aliases al ON al.tenant_id = $1 AND al.asset_id = a.id
			 CROSS JOIN LATERAL (VALUES (al.alias_name::text), (al.snapshot->'properties'->>'hostname'), (al.snapshot->'properties'->>'fqdn')) v(name)
			UNION ALL
			SELECT a.name, v.name, 'recorded' FROM a CROSS JOIN LATERAL (VALUES (a.hostname), (a.fqdn)) v(name)) o
		 WHERE o.name <> '' AND rtrim(lower(o.name), '.') <> rtrim(lower(o.asset), '.')`,
		tenantID.String(), pq.Array(names))
	if err != nil {
		return nil, fmt.Errorf("other names of assets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []scopedom.OtherName
	for rows.Next() {
		var o scopedom.OtherName
		if err := rows.Scan(&o.Asset, &o.Name, &o.Kind); err != nil {
			return nil, fmt.Errorf("other names of assets: %w", err)
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("other names of assets: %w", err)
	}
	return out, nil
}

// renameRepositorySQL gives repository asset $2 of tenant $1 the name $3 when
// no other asset holds it, and writes the former name to its history. One row
// is affected when it was renamed.
const renameRepositorySQL = `
	WITH old AS (
		SELECT id, name FROM assets
		 WHERE tenant_id = $1 AND id = $2 AND asset_type = 'repository' AND name <> $3::text
		   AND NOT EXISTS (SELECT 1 FROM assets o WHERE o.tenant_id = $1 AND o.name = $3::text)
		   FOR UPDATE
	), done AS (
		UPDATE assets a SET name = $3::text, updated_at = NOW() FROM old
		 WHERE a.tenant_id = $1 AND a.id = old.id
		RETURNING a.id
	)
	INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source)
	SELECT $1, old.id, 'renamed', 'name', old.name, $3::text, 'system' FROM old JOIN done ON done.id = old.id`
