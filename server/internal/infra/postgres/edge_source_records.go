package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Stale marks of an edge link's own source records (RFC-159). An edge that
// stops seeing something says so ("gone", or absence from a complete
// snapshot); that marks only the link's source record of each finding as
// stale. The finding, its status, its observation state and every other
// source's record are untouched: nothing is resolved by the edge.

// edgeSourceScope limits a statement to one link's source records.
const edgeSourceScope = `r.tenant_id = $1 AND r.channel = 'connector' AND r.sender = $2 AND r.tool LIKE 'edge:%' AND r.stale_at IS NULL`

// MarkEdgeSourceGone marks the link's source records stale for the
// findings on assets named in assetNames and the findings whose platform
// fingerprint or one of whose partial fingerprints is in findingKeys.
func (r *FindingRepository) MarkEdgeSourceGone(ctx context.Context, tenantID shared.ID, sender string,
	assetNames, findingKeys []string, reason string, at time.Time) (int64, error) {
	if sender == "" || (len(assetNames) == 0 && len(findingKeys) == 0) {
		return 0, nil
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE finding_source_records r SET stale_at = $5, stale_reason = $6, updated_at = now()
		WHERE `+edgeSourceScope+`
		  AND r.finding_id IN (
			SELECT f.id FROM findings f JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id
			WHERE f.tenant_id = $1 AND a.name = ANY($3)
			UNION
			SELECT f.id FROM findings f
			WHERE f.tenant_id = $1 AND (f.fingerprint = ANY($4)
				OR EXISTS (SELECT 1 FROM jsonb_each_text(COALESCE(f.partial_fingerprints, '{}'::jsonb)) e WHERE e.value = ANY($4))))`,
		tenantID.String(), sender, pq.Array(assetNames), pq.Array(findingKeys), at, reason)
	if err != nil {
		return 0, fmt.Errorf("mark edge source records gone: %w", err)
	}
	return res.RowsAffected()
}

// MarkEdgeSourceNotSeenSince marks stale the link's source records no
// sighting touched since since (platform time; every sighting sets
// updated_at, while last_seen_at is the edge's own clock): what a complete
// snapshot whose first page the platform applied at since did not report.
func (r *FindingRepository) MarkEdgeSourceNotSeenSince(ctx context.Context, tenantID shared.ID, sender string, since, at time.Time) (int64, error) {
	if sender == "" {
		return 0, nil
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE finding_source_records r SET stale_at = $4, stale_reason = 'not_seen', updated_at = now()
		WHERE `+edgeSourceScope+` AND r.updated_at < $3`,
		tenantID.String(), sender, since, at)
	if err != nil {
		return 0, fmt.Errorf("mark edge source records not seen: %w", err)
	}
	return res.RowsAffected()
}
