package widgets

// The emerging-threats breakdown (docs/architecture/dashboards.md, "Emerging
// threats"): the open emerging-threat alerts affecting the reader's scope by
// level, counted with the alert list's own summary statement, so each level
// equals the list it opens for the same viewer.

import (
	"context"
	"net/url"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
)

const metricEmergingThreats = "intel.emerging_threats"

// ReasonNoThreatAlerts: no emerging-threat alert ever affected an asset in
// the scope, so "no open alert" would read as an all-clear the feed has not
// earned yet.
const ReasonNoThreatAlerts = "no_threat_alerts"

// Rows, in the order the web keeps: the levels of the alerts that affect the
// scope, then the open alerts nobody can tell about yet (hosts of unknown
// version only).
var alertRows = []string{"immediate", "digest", "listed", alertRowUnsure}

const alertRowUnsure = "unsure"

// emergingThreats counts the open alerts in scope: by level when they affect
// it, and in a row of their own when no host's version is known. A row opens
// the alert list's tab with the same alerts; an empty row has no link. Not measured while no alert in any state is in the scope.
func (s *Service) emergingThreats(ctx context.Context, v *WidgetValue, scope dashboard.ReadScope) error {
	c, err := s.facts.EmergingThreats(ctx, scope)
	if err != nil {
		return err
	}
	if c.Seen == 0 {
		v.State, v.Reason = StateNotMeasured, ReasonNoThreatAlerts
		return nil
	}
	counts := map[string]int64{"immediate": c.Immediate, "digest": c.Digest, "listed": c.Listed, alertRowUnsure: c.Unsure}
	out := &CategoryValue{Rows: make([]CategoryRow, 0, len(alertRows))}
	for _, level := range alertRows {
		row := CategoryRow{Key: level, Value: float64(counts[level])}
		if counts[level] > 0 {
			row.Drill = emergingThreatsHref(level)
		}
		out.Rows = append(out.Rows, row)
		out.Total += row.Value
	}
	v.Category = out
	if out.Total > 0 {
		v.Drill = "/emerging-threats"
	}
	return nil
}

// emergingThreatsHref is the alert list's tab and level behind a row (the
// list's own view and level parameters).
func emergingThreatsHref(row string) string {
	q := url.Values{}
	if row == alertRowUnsure {
		q.Set("view", string(threatalert.ViewUnsure))
	} else {
		q.Set("view", string(threatalert.ViewAffected))
		q.Set("level", row)
	}
	return "/emerging-threats?" + q.Encode()
}
