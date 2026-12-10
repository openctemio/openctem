package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/vulncatalog"
)

// SSVCLookup gives the finding-priority classifier the CISA SSVC
// exploitation values (implements finding.SSVCRepository). It reads them
// through the vulnerability catalog reader: global reference data keyed by
// CVE id, no tenant column, no tenant input.
type SSVCLookup struct {
	catalog vulncatalog.Reader
}

// NewSSVCLookup creates the lookup over the catalog reader of db.
func NewSSVCLookup(db *sql.DB) *SSVCLookup {
	return &SSVCLookup{catalog: NewVulnCatalogReader(&DB{DB: db})}
}

var _ finding.SSVCRepository = (*SSVCLookup)(nil)

// GetByCVEIDs returns the SSVC value of each given CVE the catalog has,
// keyed by the canonical CVE id, in reads of at most vulncatalog.MaxBatch
// ids. Any read error fails the whole lookup (the caller then keeps the
// stored values).
func (l *SSVCLookup) GetByCVEIDs(ctx context.Context, cveIDs []string) (map[string]finding.SSVCData, error) {
	out := make(map[string]finding.SSVCData)
	for start := 0; start < len(cveIDs); start += vulncatalog.MaxBatch {
		part := cveIDs[start:min(start+vulncatalog.MaxBatch, len(cveIDs))]
		vals, err := l.catalog.SSVC(ctx, part)
		if err != nil {
			return nil, fmt.Errorf("ssvc lookup: %w", err)
		}
		for _, v := range vals {
			out[v.CVEID] = finding.SSVCData{Exploitation: v.Exploitation, Updated: v.Updated, Baseline: v.Baseline}
		}
	}
	return out, nil
}
