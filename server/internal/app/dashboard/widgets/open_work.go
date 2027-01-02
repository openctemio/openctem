package widgets

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
)

// workFacts makes every read of open findings a read of the work:
// informational findings are counted apart
// (docs/architecture/dashboard-metrics.md, "Open findings and informational
// findings"), unless the read asks by severity.
type workFacts struct{ dashboard.FactReader }

func workOnly(f dashboard.WidgetFilter) dashboard.WidgetFilter {
	f.Work = len(f.Severity) == 0 && !f.AllSeverities
	return f
}

func (w workFacts) CountOpen(ctx context.Context, scope dashboard.ReadScope, f dashboard.WidgetFilter, groupBy []dashboard.Dimension) ([]dashboard.CountRow, error) {
	return w.FactReader.CountOpen(ctx, scope, workOnly(f), groupBy)
}

func (w workFacts) SLAWithin(ctx context.Context, scope dashboard.ReadScope, f dashboard.WidgetFilter) (int64, int64, error) {
	return w.FactReader.SLAWithin(ctx, scope, workOnly(f))
}

func (w workFacts) Days(ctx context.Context, scope dashboard.ReadScope, f dashboard.WidgetFilter, groupBy dashboard.Dimension, from, to time.Time) ([]dashboard.DayRow, error) {
	return w.FactReader.Days(ctx, scope, workOnly(f), groupBy, from, to)
}

func (w workFacts) Rank(ctx context.Context, scope dashboard.ReadScope, kind dashboard.RankKind, f dashboard.WidgetFilter, limit int) ([]dashboard.RankItem, error) {
	return w.FactReader.Rank(ctx, scope, kind, workOnly(f), limit)
}
