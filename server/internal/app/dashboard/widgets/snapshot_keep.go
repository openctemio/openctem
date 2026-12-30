package widgets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A widget that could not be computed keeps the last figure it had for the
// same reader scope and the same question (docs/architecture/dashboards.md,
// "Snapshots and refresh").

const (
	// firstRetry is when a dashboard with a failed widget is computed again;
	// each further failure doubles the distance, up to maxRetry.
	firstRetry = 5 * time.Minute
	maxRetry   = time.Hour
	// retrySpread is the part of the distance added at random, so dashboards
	// that failed together do not come back together.
	retrySpread = 0.25
)

// storedData is a snapshot's stored form: the result, and what the next
// computation needs to know about it. The extra fields never leave the
// server (a read decodes DashboardData only).
type storedData struct {
	*DashboardData
	// Specs fingerprints the question of each widget, by position.
	Specs []string `json:"specs,omitempty"`
	// Failures counts the computations in a row with a failed widget.
	Failures int `json:"failures,omitempty"`
}

// specHashes fingerprints what each widget asks, without its place or size.
func specHashes(ws []dashboard.Widget) []string {
	out := make([]string, len(ws))
	for i, w := range ws {
		raw, _ := json.Marshal([]any{w.WidgetType, w.Config})
		sum := sha256.Sum256(raw)
		out[i] = hex.EncodeToString(sum[:8])
	}
	return out
}

// keepLastFigures puts the last good figure back where a widget of out
// failed, and returns how many computations in a row had a failed widget (0:
// none failed). Only the snapshot of the same tenant, owner, kind and scope
// key is used: a figure never reaches a reader of another scope.
func (s *Service) keepLastFigures(ctx context.Context, out *DashboardData, d *dashboard.Dashboard, key, lh string) (int, error) {
	var failed []int
	computed := false
	for i := range out.Widgets {
		switch w := &out.Widgets[i]; {
		case w.State == StateError:
			failed = append(failed, i)
		case hasAnswer(w) && w.Metric != "":
			computed = true
		}
	}
	if len(failed) == 0 {
		return 0, nil
	}
	snap, err := s.snapshots.GetSnapshot(ctx, d.TenantID(), d.ID())
	if err != nil {
		return 0, fmt.Errorf("last dashboard snapshot: %w", err)
	}
	if snap == nil || snap.TenantID != d.TenantID() || snap.OwnerID != d.UserID() || snap.Kind != d.Kind() || snap.ScopeKey != key {
		return 1, nil
	}
	prev, ok := readStored(snap.Data)
	if !ok {
		return 1, nil // unreadable: as good as none
	}
	if shared.StampedInFuture(prev.ComputedAt, s.now()) {
		prev.ComputedAt = s.now().UTC() // written while the clock ran ahead
	}
	now := specHashes(d.Widgets())
	last := map[string]*WidgetValue{}
	for i := range prev.Widgets {
		switch {
		case !hasAnswer(&prev.Widgets[i]):
		case i < len(prev.Specs):
			last[prev.Specs[i]] = &prev.Widgets[i]
		case len(prev.Specs) == 0 && snap.LayoutHash == lh && i < len(now):
			// Stored before the questions were: the same layout asks the same.
			last[now[i]] = &prev.Widgets[i]
		}
	}
	kept := 0
	for _, i := range failed {
		old := last[now[i]]
		if old == nil {
			continue
		}
		v := *old
		v.ID, v.Index = out.Widgets[i].ID, out.Widgets[i].Index
		if v.FiguresAt == nil {
			at := prev.ComputedAt
			v.FiguresAt = &at
		}
		out.Widgets[i] = v
		kept++
	}
	if kept > 0 && !computed {
		// Nothing is new: the dashboard is as old as it was.
		out.ComputedAt = prev.ComputedAt
	}
	return prev.Failures + 1, nil
}

// readStored decodes a snapshot, false when it cannot be read.
func readStored(raw []byte) (storedData, bool) {
	var d storedData
	err := json.Unmarshal(raw, &d)
	return d, err == nil && d.DashboardData != nil
}

// hasAnswer reports a widget that was computed: a figure, or the reason why
// there is none to measure.
func hasAnswer(w *WidgetValue) bool {
	return w.State == StateReady || w.State == StateNotMeasured
}

// retryFailed brings the next refresh forward after failures computations in
// a row with a failed widget. A dashboard without a scheduled refresh keeps
// none.
func (s *Service) retryFailed(next *time.Time, failures int) *time.Time {
	if failures == 0 || next == nil {
		return next
	}
	wait := maxRetry
	if n := failures - 1; n < 5 {
		wait = min(firstRetry<<n, maxRetry)
	}
	wait += time.Duration(rand.Float64() * retrySpread * float64(wait)) //nolint:gosec // G404: spreads load, not a secret
	if at := s.now().Add(wait); at.Before(*next) {
		return &at
	}
	return next
}

// hideCurrentTimes drops the time of a kept figure that is not older than
// the refresh schedule: it is as current as the schedule promises.
func (s *Service) hideCurrentTimes(out *DashboardData, interval dashboard.Interval) {
	p := interval.Period()
	for i := range out.Widgets {
		if at := out.Widgets[i].FiguresAt; at != nil && s.now().Sub(*at) <= p {
			out.Widgets[i].FiguresAt = nil
		}
	}
}
