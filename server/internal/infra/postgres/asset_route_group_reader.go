package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AssetRouteGroupReader lists the asset groups of an asset for ticket
// routing rules (docs/architecture/ticketing-integration.md, "Routing
// rules"). Only groups of the asset's own tenant are read.
type AssetRouteGroupReader struct{ db *DB }

// NewAssetRouteGroupReader creates the reader.
func NewAssetRouteGroupReader(db *DB) *AssetRouteGroupReader { return &AssetRouteGroupReader{db: db} }

// AssetGroupKeys returns each group of the tenant's asset twice: by id and
// by lower-cased name, so a rule may name either.
func (r *AssetRouteGroupReader) AssetGroupKeys(ctx context.Context, tenantID, assetID shared.ID) ([]string, error) {
	var ids, names pq.StringArray
	err := r.db.QueryRowContext(ctx, `
		SELECT COALESCE(array_agg(g.id::text ORDER BY g.id), '{}'), COALESCE(array_agg(g.name ORDER BY g.id), '{}')
		FROM asset_group_members m
		JOIN assets a ON a.id = m.asset_id AND a.tenant_id = $1
		JOIN asset_groups g ON g.id = m.asset_group_id AND g.tenant_id = $1
		WHERE m.asset_id = $2`, tenantID.String(), assetID.String()).Scan(&ids, &names)
	if err != nil {
		return nil, fmt.Errorf("asset route groups: %w", err)
	}
	keys := make([]string, 0, 2*len(ids))
	for i := range ids {
		keys = append(keys, ids[i])
		if n := strings.ToLower(strings.TrimSpace(names[i])); n != "" {
			keys = append(keys, n)
		}
	}
	return keys, nil
}
