package postgres

import (
	"context"
	"fmt"
	"slices"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// secretPlacesSQL reads where the reported secrets of the assets asked about
// are, in any status. The paths are compared by the reader, which knows the
// forms of a path. The condition is the one of idx_findings_secret_places.
const secretPlacesSQL = `
	SELECT f.id, f.asset_id, f.file_path, COALESCE(f.start_line, 0), COALESCE(f.end_line, 0)
	FROM findings f
	WHERE f.tenant_id = $1 AND f.asset_id = ANY($2::uuid[]) AND f.file_path <> ''
	  AND (f.source = 'secret' OR f.finding_type = 'secret' OR f.secret_type <> '')`

// SecretPlaces implements codeview.Places with one query.
func (r *FindingRepository) SecretPlaces(ctx context.Context, tenantID shared.ID, files []codeview.File) ([]codeview.Place, error) {
	var assets []string
	for _, f := range files {
		if id := f.AssetID.String(); !slices.Contains(assets, id) {
			assets = append(assets, id)
		}
	}
	if len(assets) == 0 {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, secretPlacesSQL, tenantID.String(), pq.Array(assets))
	if err != nil {
		return nil, fmt.Errorf("read secret places: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []codeview.Place
	for rows.Next() {
		var (
			p         codeview.Place
			id, asset string
		)
		if err := rows.Scan(&id, &asset, &p.Path, &p.Start, &p.End); err != nil {
			return nil, fmt.Errorf("read secret places: %w", err)
		}
		if p.FindingID, err = shared.IDFromString(id); err != nil {
			return nil, fmt.Errorf("read secret places: %w", err)
		}
		if p.AssetID, err = shared.IDFromString(asset); err != nil {
			return nil, fmt.Errorf("read secret places: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read secret places: %w", err)
	}
	return out, nil
}
