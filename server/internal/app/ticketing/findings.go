package ticketing

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// ErrFindingsNotChecked: a finding behind the content could not be loaded, so
// the gate cannot tell whether the content may leave. Nothing is sent; the
// next attempt lists the findings again.
var ErrFindingsNotChecked = errors.New("the findings could not all be checked; nothing is sent")

// FindingsByID is the finding read LoadFindings needs.
type FindingsByID interface {
	GetByIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]*vulnerability.Finding, error)
}

// findingBatch bounds one finding read of LoadFindings.
const findingBatch = 500

// LoadFindings loads the findings that decide what may leave the platform,
// each once. It fails closed: a finding that cannot be loaded may be the one
// that restricts the content, so a shorter answer is ErrFindingsNotChecked.
// No ids, no findings.
func LoadFindings(ctx context.Context, r FindingsByID, tenantID shared.ID, ids []shared.ID) ([]*vulnerability.Finding, error) {
	seen := make(map[shared.ID]bool, len(ids))
	distinct := make([]shared.ID, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			distinct = append(distinct, id)
		}
	}
	out := make([]*vulnerability.Finding, 0, len(distinct))
	for start := 0; start < len(distinct); start += findingBatch {
		fs, err := r.GetByIDs(ctx, tenantID, distinct[start:min(start+findingBatch, len(distinct))])
		if err != nil {
			return nil, fmt.Errorf("load the findings: %w", err)
		}
		out = append(out, fs...)
	}
	if len(out) != len(distinct) {
		return nil, ErrFindingsNotChecked
	}
	return out, nil
}
