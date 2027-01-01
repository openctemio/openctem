package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// reasonSeenBehindBlockPage is the timeline reason of a closed finding a
// report saw only behind a block page or a rate-limit answer.
const reasonSeenBehindBlockPage = "seen_behind_block_page"

// seenBehindBlockPageQuery writes one timeline entry per report on the
// findings that the sighting would have reopened (the conditions of
// autoReopenSQL; a duplicate counts for the finding it was folded into).
// $1 tenant, $2 the sightings, $3 the report.
var seenBehindBlockPageQuery = `
	WITH seen AS (
		SELECT * FROM jsonb_to_recordset($2::jsonb) AS s(fingerprint text, hold_reasons jsonb, observed_at timestamptz)
	), hit AS (
		SELECT DISTINCT ON (f.id) f.id, seen.hold_reasons
		FROM seen
		JOIN findings d ON d.tenant_id = $1 AND d.fingerprint = seen.fingerprint
		JOIN findings f ON f.tenant_id = $1
			AND f.id = CASE WHEN d.status = 'duplicate' AND d.duplicate_of IS NOT NULL THEN d.duplicate_of ELSE d.id END
			AND f.asset_id = d.asset_id
		WHERE f.status IN ` + regressionReopenFromSQL + `
			AND f.closure_reason IS DISTINCT FROM 'mitigated'
			AND NOT (f.status = 'resolved' AND f.verification = 'vex_statement' AND f.vex_statement_id IS NOT NULL)
			AND (f.resolved_at IS NULL OR f.resolved_at < seen.observed_at)
	)
	INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
	SELECT $1, hit.id, 'metadata_updated', 'scanner', 'system: blocked scan answer',
		jsonb_build_object('reason', '` + reasonSeenBehindBlockPage + `', 'hold_reasons', hit.hold_reasons, 'scan_id', $3::text), 'auto',
		'Seen again only behind a block page or a rate-limit answer. Not reopened.'
	FROM hit
	WHERE NOT EXISTS (SELECT 1 FROM finding_activities fa WHERE fa.tenant_id = $1 AND fa.finding_id = hit.id
		AND fa.changes->>'reason' = '` + reasonSeenBehindBlockPage + `' AND fa.changes->>'scan_id' = $3::text)`

// NoteSeenBehindBlockPage records, on the closed findings among sightings,
// that the report saw them only behind a block page: they stay closed.
func (r *FindingRepository) NoteSeenBehindBlockPage(ctx context.Context, tenantID shared.ID, reportID string,
	sightings []vulnerability.BlockedSighting) error {
	if len(sightings) == 0 {
		return nil
	}
	data, err := json.Marshal(sightings)
	if err != nil {
		return fmt.Errorf("encode blocked sightings: %w", err)
	}
	if _, err := r.db.ExecContext(ctx, seenBehindBlockPageQuery, tenantID.String(), string(data), reportID); err != nil {
		return fmt.Errorf("note findings seen behind a block page: %w", err)
	}
	return nil
}
