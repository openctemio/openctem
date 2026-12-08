package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/finding"
)

// SSVCLookup reads the CISA SSVC exploitation values for the finding-priority
// classifier (implements finding.SSVCRepository). vuln_ssvc is global
// reference data keyed by CVE id: no tenant column, no tenant input.
type SSVCLookup struct {
	db *sql.DB
}

// NewSSVCLookup creates the lookup.
func NewSSVCLookup(db *sql.DB) *SSVCLookup { return &SSVCLookup{db: db} }

var _ finding.SSVCRepository = (*SSVCLookup)(nil)

// ssvcLookupMax bounds the CVE ids of one lookup (a classifier batch is far
// smaller).
const ssvcLookupMax = 10000

// GetByCVEIDs returns the SSVC value of each given CVE the stream has. A
// value is a baseline value when its row has not changed since the stream's
// first apply (vuln_ssvc_state.first_applied_at).
func (l *SSVCLookup) GetByCVEIDs(ctx context.Context, cveIDs []string) (map[string]finding.SSVCData, error) {
	out := make(map[string]finding.SSVCData)
	for start := 0; start < len(cveIDs); start += ssvcLookupMax {
		part := cveIDs[start:min(start+ssvcLookupMax, len(cveIDs))]
		rows, err := l.db.QueryContext(ctx, `
			SELECT s.cve_id, s.exploitation, s.updated_at,
			       COALESCE(s.synced_at <= st.first_applied_at, false)
			FROM vuln_ssvc s
			LEFT JOIN vuln_ssvc_state st ON st.singleton
			WHERE s.cve_id = ANY($1::text[])`, pq.Array(part))
		if err != nil {
			return nil, fmt.Errorf("ssvc lookup: %w", err)
		}
		for rows.Next() {
			var (
				id, expl string
				upd      time.Time
				baseline bool
			)
			if err := rows.Scan(&id, &expl, &upd, &baseline); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("ssvc lookup scan: %w", err)
			}
			out[id] = finding.SSVCData{Exploitation: expl, Updated: upd, Baseline: baseline}
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, fmt.Errorf("ssvc lookup rows: %w", err)
		}
	}
	return out, nil
}
