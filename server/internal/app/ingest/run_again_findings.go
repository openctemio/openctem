package ingest

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// seenLaterReader is implemented by the postgres finding repository.
type seenLaterReader interface {
	FindingsSeenLater(ctx context.Context, tenantID shared.ID, fingerprints []string, scanID string, at time.Time) (map[string]bool, error)
}

// latestSightingsOf are the findings whose latest sighting is this report's: all
// of them, but for a report that failed and ran again later, those no newer
// scan saw. When that cannot be read, none.
func latestSightingsOf[T any](ctx context.Context, p *FindingProcessor, tenantID shared.ID, items []T, fingerprint func(T) string) ([]T, error) {
	at, ranAgain := vulnerability.OldReportSeenAt(ctx)
	repo, ok := p.repo.(seenLaterReader)
	if !ranAgain || !ok || len(items) == 0 {
		return items, nil
	}
	fps := make([]string, 0, len(items))
	for i := range items {
		fps = append(fps, fingerprint(items[i]))
	}
	later, err := repo.FindingsSeenLater(ctx, tenantID, fps, reportIDOf(ctx), at)
	if err != nil {
		return nil, err
	}
	out := make([]T, 0, len(items))
	for i := range items {
		if !later[fingerprint(items[i])] {
			out = append(out, items[i])
		}
	}
	return out, nil
}
