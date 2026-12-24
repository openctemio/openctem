package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// KnownFacts reads what is known about repositories
// (docs/specs/repository-page-true-values.md). asset_repositories fills
// default_branch with 'main' and visibility with 'private' when nobody said
// them, so these two values count only when the row carries a clone address
// (an import, or a person who described the repository). Another value was
// never filled in by the platform and always counts.
//
//   - default branch: the one every reader takes (defaultBranchIDSQL), else
//     the row's.
//   - visibility: what the signed token of the last CI run said (the newest
//     20 runs are looked at), else the row's.
//   - host default branch: what the code host named last.
//   - last scan: the newest over the repository and its branches.
func (r *RepositoryExtensionRepository) KnownFacts(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (map[shared.ID]asset.RepositoryFacts, error) {
	out := make(map[shared.ID]asset.RepositoryFacts, len(assetIDs))
	if len(assetIDs) == 0 {
		return out, nil
	}
	ids := make([]string, len(assetIDs))
	for i, id := range assetIDs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT ar.asset_id,
			COALESCE(br.default_name,
				CASE WHEN COALESCE(ar.clone_url, '') <> '' OR ar.default_branch <> 'main' THEN ar.default_branch END, ''),
			COALESCE(run.visibility,
				CASE WHEN COALESCE(ar.clone_url, '') <> '' OR ar.visibility <> 'private' THEN ar.visibility END, ''),
			GREATEST(ar.last_scanned_at, br.scanned_at),
			COALESCE(ar.host_default_branch, '')
		FROM asset_repositories ar
		JOIN assets a ON a.id = ar.asset_id AND a.tenant_id = $1
		CROSS JOIN LATERAL (SELECT `+defaultBranchIDSQL("ar.asset_id")+` AS id) def
		LEFT JOIN LATERAL (
			SELECT MAX(b.name) FILTER (WHERE b.id = def.id) AS default_name,
				MAX(GREATEST(b.last_scanned_at, b.last_full_scan_at)) AS scanned_at
			FROM repository_branches b WHERE b.repository_id = ar.asset_id
		) br ON true
		LEFT JOIN LATERAL (
			SELECT recent.visibility FROM (
				SELECT c.visibility, c.created_at FROM ci_runs c
				WHERE c.tenant_id = $1 AND c.repository_asset_id = ar.asset_id
				ORDER BY c.created_at DESC LIMIT 20
			) recent
			WHERE recent.visibility <> '' ORDER BY recent.created_at DESC LIMIT 1
		) run ON true
		WHERE ar.asset_id = ANY($2::uuid[])`, tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("read repository facts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			id        string
			f         asset.RepositoryFacts
			scannedAt sql.NullTime
		)
		if err := rows.Scan(&id, &f.DefaultBranch, &f.Visibility, &scannedAt, &f.HostDefaultBranch); err != nil {
			return nil, fmt.Errorf("read repository facts: %w", err)
		}
		if scannedAt.Valid {
			f.LastScannedAt = &scannedAt.Time
		}
		parsed, err := shared.IDFromString(id)
		if err != nil {
			return nil, fmt.Errorf("read repository facts: %w", err)
		}
		out[parsed] = f
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read repository facts: %w", err)
	}
	return out, nil
}
