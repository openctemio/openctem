package postgres

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ finding.FixClaimReader = (*FindingRepository)(nil)

// FixClaimers returns the last person who marked each finding's fix applied
// since it was last reopened after a close. A claim by a tracker or a sensor
// names no person and does not hide an earlier person's claim.
func (r *FindingRepository) FixClaimers(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) (map[shared.ID]shared.ID, error) {
	out := map[shared.ID]shared.ID{}
	if len(findingIDs) == 0 {
		return out, nil
	}
	ids := make([]string, len(findingIDs))
	for i, id := range findingIDs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT ON (a.finding_id) a.finding_id::text, a.actor_id::text
		FROM finding_activities a
		WHERE a.tenant_id = $1 AND a.finding_id = ANY($2::uuid[])
		  AND a.actor_id IS NOT NULL AND a.actor_type = 'user'
		  AND a.changes->>'new_status' = 'fix_applied'
		  AND NOT EXISTS (
			SELECT 1 FROM finding_activities o
			WHERE o.tenant_id = a.tenant_id AND o.finding_id = a.finding_id
			  AND o.changes->>'old_status' = 'resolved' AND o.created_at > a.created_at)
		ORDER BY a.finding_id, a.created_at DESC`, tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("read fix claimers: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var fid, uid string
		if err := rows.Scan(&fid, &uid); err != nil {
			return nil, fmt.Errorf("scan fix claimer: %w", err)
		}
		f, ferr := shared.IDFromString(fid)
		u, uerr := shared.IDFromString(uid)
		if ferr != nil || uerr != nil {
			return nil, fmt.Errorf("fix claimer: invalid id")
		}
		out[f] = u
	}
	return out, rows.Err()
}
