package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Writes of a report that failed and ran again later
// (docs/specs/failed-report-runs-again.md).

// oldReportTime is when the source of such a report saw what it reports; NULL
// for every other write, whose sighting is now.
func oldReportTime(ctx context.Context) sql.NullTime {
	t, ok := vulnerability.OldReportSeenAt(ctx)
	return sql.NullTime{Time: t, Valid: ok}
}

// seenLaterSQL: finding alias was seen after the time parameter at, which is
// NULL for a sighting of now.
func seenLaterSQL(alias, at string) string {
	return `(` + at + `::timestamptz IS NOT NULL AND ` + alias + `.last_seen_at > ` + at + `::timestamptz)`
}

// FindingsSeenLater returns the fingerprints whose finding another scan than
// scanID saw after at. Tenant-scoped; the ingest asks before it replaces what
// is stored of the latest sighting.
func (r *FindingRepository) FindingsSeenLater(ctx context.Context, tenantID shared.ID, fingerprints []string, scanID string, at time.Time,
) (map[string]bool, error) {
	out := map[string]bool{}
	if len(fingerprints) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.fingerprint FROM findings f
		WHERE f.tenant_id = $1 AND f.fingerprint = ANY($2) AND f.last_seen_at > $3 AND f.scan_id IS DISTINCT FROM $4`,
		tenantID.String(), pq.Array(fingerprints), at, scanID)
	if err != nil {
		return nil, fmt.Errorf("list findings a newer scan saw: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			return nil, fmt.Errorf("scan a finding a newer scan saw: %w", err)
		}
		out[fp] = true
	}
	return out, rows.Err()
}
