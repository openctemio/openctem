package widgets

// Names on an organization dashboard. Its totals are the organization's and
// the same for every permitted viewer; names (findings, assets, fixes,
// campaigns, attack routes) are only the ones this viewer may open now.
// Spec: docs/specs/dashboard-names-by-viewer.md.

import (
	"context"
	"fmt"

	"golang.org/x/sync/errgroup"

	dashboardapp "github.com/openctemio/openctem/server/internal/app/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// orgForViewer is the one exit of every organization read (data, refresh and
// the home page): the rules of every read (forViewer), then the ones that
// hold because the figures were computed for the whole organization and not
// for this viewer. It never changes what is stored.
//
// A viewer is restricted, for a widget, when their data scope is narrower
// than the organization or they may not read what the metric names.
func (s *Service) orgForViewer(ctx context.Context, d *DashboardData, c dashboardapp.Caller) (*DashboardData, error) {
	out, err := s.forViewer(ctx, d, c, s.campaignViewer(ctx, c))
	if err != nil {
		return nil, err
	}
	maskWhere(out, refusedOnOrganization)
	if c.Has != nil && !c.Has(permission.FindingsRead.String()) {
		out.OutOfScope = nil
	}
	scope, err := s.dataScope.ResolveStrict(ctx, c.TenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	if err := s.limitNames(ctx, out, c, scope); err != nil {
		return nil, err
	}
	// After the names, so that a row the viewer may not see says nothing.
	for i := range out.Widgets {
		if m, ok := dashboard.LookupMetric(out.Widgets[i].Metric); ok {
			foldWidget(&out.Widgets[i], m, scope.Restricted() || !mayRead(c, m))
		}
	}
	return out, nil
}

// mayRead: the caller may read the entity the metric is about.
func mayRead(c dashboardapp.Caller, m dashboard.Metric) bool {
	return c.Has == nil || c.Has(metricPermission(m).String())
}

// refusedOnOrganization: a figure about a named person is never part of an
// organization dashboard.
func refusedOnOrganization(m dashboard.Metric) bool { return m.AboutPerson }

// metricCampaignProgress lists campaigns by name.
const metricCampaignProgress = "remediation.campaign_progress"

// kindCarriesNames says, for every metric kind, whether its result names
// things a viewer must be able to open. A breakdown is decided per metric
// (breakdownCarriesNames). A new kind must be listed here and, when true,
// handled by limitNames.
var kindCarriesNames = map[dashboard.MetricKind]bool{
	dashboard.MetricKindItems:        true,
	dashboard.MetricKindPaths:        true,
	dashboard.MetricKindLevers:       true,
	dashboard.MetricKindBrief:        true,
	dashboard.MetricKindBreakdown:    false,
	dashboard.MetricKindCount:        false,
	dashboard.MetricKindRatio:        false,
	dashboard.MetricKindDuration:     false,
	dashboard.MetricKindSeries:       false,
	dashboard.MetricKindAssetCount:   false,
	dashboard.MetricKindStages:       false,
	dashboard.MetricKindExposureFlow: false,
	dashboard.MetricKindIntake:       false,
	dashboard.MetricKindKPIs:         false,
	dashboard.MetricKindPosture:      false,
}

// breakdownCarriesNames are the breakdowns whose rows name things.
var breakdownCarriesNames = map[string]bool{metricCampaignProgress: true}

func carriesNames(m dashboard.Metric) bool {
	return kindCarriesNames[m.Kind] || breakdownCarriesNames[m.ID]
}

// namedRead is what one viewer may see named in one read.
type namedRead struct {
	visible   map[shared.ID]bool
	campaigns map[string]bool
}

// limitNames removes, from every widget that carries names, the rows and
// titles this viewer may not open. For a restricted viewer (orgForViewer)
// NamesLimited says so, whether or not anything was
// removed, so it tells nothing about what was removed. Totals are kept.
func (s *Service) limitNames(ctx context.Context, d *DashboardData, c dashboardapp.Caller, scope *shared.DataScope) error {
	// The widgets to limit, each with whether the viewer may read its entity.
	limited := map[int]bool{}
	var assetIDs []shared.ID
	wantCampaigns := false
	for i := range d.Widgets {
		w := &d.Widgets[i]
		m, ok := dashboard.LookupMetric(w.Metric)
		if !ok || !carriesNames(m) {
			continue
		}
		may := mayRead(c, m)
		if may && !scope.Restricted() {
			continue
		}
		limited[i] = may
		if !may {
			continue
		}
		assetIDs = appendAssetIDs(assetIDs, w)
		wantCampaigns = wantCampaigns || (m.ID == metricCampaignProgress && w.Category != nil && len(w.Category.Rows) > 0)
	}
	if len(limited) == 0 {
		return nil
	}

	viewer := dashboard.ReadScope{TenantID: c.TenantID, Assets: scope, CampaignViewer: s.campaignViewer(ctx, c)}
	seen, err := s.seenNames(ctx, viewer, assetIDs, wantCampaigns)
	if err != nil {
		return err
	}
	for i, may := range limited {
		if may {
			seen.apply(&d.Widgets[i])
		} else {
			namedRead{}.apply(&d.Widgets[i])
		}
	}
	return nil
}

// seenNames asks what of the named things the viewer may see. The two checks
// are independent reads and run together, so one read holds at most two
// connections and neither waits while holding one. Either failing fails the
// whole read: no name is shown on an incomplete answer.
func (s *Service) seenNames(ctx context.Context, viewer dashboard.ReadScope, assetIDs []shared.ID, wantCampaigns bool) (namedRead, error) {
	var (
		visible map[shared.ID]bool
		own     []shared.ID
	)
	g, gctx := errgroup.WithContext(ctx)
	if len(assetIDs) > 0 {
		g.Go(guarded("names visible to viewer", func() (err error) {
			visible, err = s.facts.VisibleAssets(gctx, viewer, assetIDs)
			return err
		}))
	}
	if wantCampaigns {
		g.Go(guarded("campaigns visible to viewer", func() (err error) {
			own, err = s.facts.ActiveCampaignIDs(gctx, viewer)
			return err
		}))
	}
	if err := g.Wait(); err != nil {
		return namedRead{}, err
	}
	seen := namedRead{visible: visible, campaigns: map[string]bool{}}
	for _, id := range own {
		seen.campaigns[id.String()] = true
	}
	return seen, nil
}

// guarded runs one check on its own goroutine: a panic there is not caught by
// the request's recovery, so it is turned into the check's error.
func guarded(what string, check func() error) func() error {
	return func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("%s: panic: %v", what, p)
			}
		}()
		if err := check(); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}
}

// appendAssetIDs adds the assets a widget's rows name.
func appendAssetIDs(ids []shared.ID, w *WidgetValue) []shared.ID {
	add := func(raw string) {
		if id, err := shared.IDFromString(raw); err == nil {
			ids = append(ids, id)
		}
	}
	if w.Items != nil {
		for _, r := range w.Items.Rows {
			add(r.AssetID)
		}
	}
	if w.Paths != nil {
		for _, r := range w.Paths.Rows {
			add(r.AssetID)
		}
	}
	return ids
}

func (n namedRead) sees(rawAssetID string) bool {
	id, err := shared.IDFromString(rawAssetID)
	return err == nil && n.visible[id]
}

// apply keeps of w only what n sees, and marks it. Payloads are copied, so a
// stored or shared value is never changed. A zero namedRead sees nothing.
func (n namedRead) apply(w *WidgetValue) {
	w.NamesLimited = true
	if w.Items != nil {
		v := *w.Items
		v.Rows = keep(v.Rows, func(r ItemRow) bool { return n.sees(r.AssetID) })
		w.Items = &v
	}
	if w.Paths != nil {
		v := *w.Paths
		v.Rows = keep(v.Rows, func(r PathRow) bool { return n.sees(r.AssetID) })
		w.Paths = &v
	}
	if w.Category != nil && breakdownCarriesNames[w.Metric] {
		v := *w.Category
		v.Rows = keep(v.Rows, func(r CategoryRow) bool { return n.campaigns[r.Key] })
		w.Category = &v
	}
	// A fix title can name any asset of the organization, so it is left out
	// whole; the lever keeps its figures.
	if w.Levers != nil {
		v := LeversValue{Levers: append([]Lever{}, w.Levers.Levers...)}
		for i := range v.Levers {
			v.Levers[i].Title = ""
		}
		w.Levers = &v
	}
	if w.Brief != nil {
		v := *w.Brief
		v.Items = append([]BriefItem{}, w.Brief.Items...)
		for i := range v.Items {
			if v.Items[i].Lever != nil {
				l := *v.Items[i].Lever
				l.Title = ""
				v.Items[i].Lever = &l
			}
		}
		w.Brief = &v
	}
}

// keep returns the elements of in that ok accepts, in a new slice.
func keep[T any](in []T, ok func(T) bool) []T {
	out := make([]T, 0, len(in))
	for _, x := range in {
		if ok(x) {
			out = append(out, x)
		}
	}
	return out
}
