package postgres

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
)

// EmergingThreats implements dashboard.FactReader with the alert list's own
// summary statement (alertSummary): the tenant first, an alert counted only
// when at least one of its assets is in the read's data scope (nil: the
// whole organization). The levels are those of the "affects you" view and
// Unsure is the other open view, so each row equals the list it opens.
func (r *DashboardWidgetRepository) EmergingThreats(ctx context.Context, scope dashboard.ReadScope) (dashboard.EmergingThreatCounts, error) {
	qctx, cancel := context.WithTimeout(ctx, widgetQueryTimeout)
	defer cancel()
	c, err := alertSummary(qctx, r.db, scope.TenantID, scope.Assets, threatalert.ViewAffected)
	if err != nil {
		return dashboard.EmergingThreatCounts{}, err
	}
	return dashboard.EmergingThreatCounts{
		Seen: int64(c.Seen), Unsure: int64(c.Unsure),
		Immediate: int64(c.Immediate), Digest: int64(c.Digest), Listed: int64(c.Listed),
	}, nil
}
