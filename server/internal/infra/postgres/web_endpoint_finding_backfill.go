package postgres

// Reads of the finding endpoint backfill (refingerprint -finding-endpoints,
// docs/architecture/web-surface.md, "Endpoints a finding proves"): the open
// findings with a URL location on a live http service asset whose web
// location names no endpoint. Every query is tenant-scoped.

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// FindingEndpointCandidate is one open finding at a URL of an http service
// asset with no endpoint link.
type FindingEndpointCandidate struct {
	FindingID     string
	Fingerprint   string
	OriginAssetID shared.ID
	OriginName    string
	LocationKey   string
	// Method and StatusCode come from the finding's web location ("" and 0
	// without one).
	Method     string
	StatusCode int
	// Parameter: the web location names a parameter (the scan sent test
	// values to it).
	Parameter bool
	// HasWebLocation: the finding has a web location row to link.
	HasWebLocation bool
}

// findingEndpointOpen is the open-finding predicate the path tree counts
// (openOnAsset without the asset). Domain constants only, never input.
//
//nolint:gosec // G202: fixed SQL fragments of the domain, no input
var findingEndpointOpen = `NOT f.branch_only AND ` + vulnerability.OpenStatusSQL("f.status") + ` AND ` +
	vulnerability.NotHeldSQL("f.verification_state")

// findingEndpointCandidatesSQL pages one tenant's candidates by finding id.
//
//nolint:gosec // G202: fixed SQL fragments and numbered placeholders only
var findingEndpointCandidatesSQL = `SELECT f.id::text, f.fingerprint, f.asset_id::text, a.name, f.location_key,
	COALESCE(w.method, ''), COALESCE(w.status_code, 0), w.param_name IS NOT NULL, w.finding_id IS NOT NULL
	FROM findings f
	JOIN assets a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id AND a.deleted_at IS NULL
		AND a.asset_type = 'service' AND lower(a.sub_type) = 'http'
	LEFT JOIN finding_web_locations w ON w.tenant_id = f.tenant_id AND w.finding_id = f.id
	WHERE f.tenant_id = $1 AND f.id > $2::uuid AND f.location_key LIKE 'url:%' AND w.endpoint_id IS NULL AND ` +
	findingEndpointOpen + `
	ORDER BY f.id LIMIT $3`

// FindingEndpointCandidates returns at most limit candidates of the tenant
// after the finding id after (the zero id for the first page).
func (r *WebEndpointRepository) FindingEndpointCandidates(ctx context.Context, tenantID shared.ID, after shared.ID, limit int) ([]FindingEndpointCandidate, error) {
	rows, err := r.db.QueryContext(ctx, findingEndpointCandidatesSQL, tenantID.String(), after.String(), limit)
	if err != nil {
		return nil, fmt.Errorf("finding endpoint candidates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]FindingEndpointCandidate, 0, limit)
	for rows.Next() {
		var c FindingEndpointCandidate
		var asset string
		if err := scanNullAsZero(rows, &c.FindingID, &c.Fingerprint, &asset, &c.OriginName, &c.LocationKey, &c.Method,
			&c.StatusCode, &c.Parameter, &c.HasWebLocation); err != nil {
			return nil, fmt.Errorf("scan finding endpoint candidate: %w", err)
		}
		if c.OriginAssetID, err = shared.IDFromString(asset); err != nil {
			return nil, fmt.Errorf("finding endpoint candidate asset: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("finding endpoint candidates: %w", err)
	}
	return out, nil
}

// FindingEndpointTenants lists the tenants with at least one candidate.
func (r *WebEndpointRepository) FindingEndpointTenants(ctx context.Context) ([]shared.ID, error) {
	//nolint:gosec // G202: fixed SQL fragments only
	q := `SELECT DISTINCT f.tenant_id::text FROM findings f
	JOIN assets a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id AND a.deleted_at IS NULL
		AND a.asset_type = 'service' AND lower(a.sub_type) = 'http'
	LEFT JOIN finding_web_locations w ON w.tenant_id = f.tenant_id AND w.finding_id = f.id
	WHERE f.location_key LIKE 'url:%' AND w.endpoint_id IS NULL AND ` + findingEndpointOpen
	rows, err := r.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("finding endpoint tenants: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("scan finding endpoint tenant: %w", err)
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, fmt.Errorf("finding endpoint tenant: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListedTemplates returns which of the template hashes the origin asset of
// the tenant lists (for a dry run, which writes nothing).
func (r *WebEndpointRepository) ListedTemplates(ctx context.Context, tenantID, originAssetID shared.ID, hashes []string) (map[string]bool, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT template_hash FROM web_endpoints
		WHERE tenant_id = $1 AND origin_asset_id = $2 AND template_hash = ANY($3::text[])`,
		tenantID.String(), originAssetID.String(), pq.Array(hashes))
	if err != nil {
		return nil, fmt.Errorf("listed templates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]bool, len(hashes))
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, fmt.Errorf("scan listed template: %w", err)
		}
		out[h] = true
	}
	return out, rows.Err()
}
