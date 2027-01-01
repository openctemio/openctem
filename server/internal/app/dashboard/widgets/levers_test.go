package widgets

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	dashboardapp "github.com/openctemio/openctem/server/internal/app/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// storyFacts answers open counts per filter shape, the seven-day flows and
// the top fix, and records every scope it was asked for.
type storyFacts struct {
	ctemFacts
	priorityOpen int64
	kevByClass   []dashboard.CountRow // keys: class, severity
	brByClass    []dashboard.CountRow
	due, past    int64
	kevOpen      int64
	days         []dashboard.DayRow
	fix          *dashboard.FixLever
	daysFrom     time.Time
}

func (f *storyFacts) CountOpen(_ context.Context, s dashboard.ReadScope, w dashboard.WidgetFilter, gb []dashboard.Dimension) ([]dashboard.CountRow, error) {
	f.scopes = append(f.scopes, s)
	byClass := len(gb) == 2
	switch {
	case w.KEV != nil && byClass:
		return f.kevByClass, nil
	case w.KEV != nil:
		return []dashboard.CountRow{{Count: f.kevOpen}}, nil
	case len(w.SLAState) == 1 && w.SLAState[0] == "breached" && byClass:
		return f.brByClass, nil
	case len(w.SLAState) == 1 && w.SLAState[0] == "breached":
		return []dashboard.CountRow{{Count: f.past}}, nil
	case len(w.SLAState) == 1 && w.SLAState[0] == "warning":
		return []dashboard.CountRow{{Count: f.due}}, nil
	case len(w.PriorityClass) == 2 && len(gb) == 1:
		p0 := f.priorityOpen / 3
		return []dashboard.CountRow{{Keys: []string{"P0"}, Count: p0}, {Keys: []string{"P1"}, Count: f.priorityOpen - p0}}, nil
	case len(w.PriorityClass) == 2:
		return []dashboard.CountRow{{Count: f.priorityOpen}}, nil
	}
	return nil, nil
}

func (f *storyFacts) Days(_ context.Context, s dashboard.ReadScope, _ dashboard.WidgetFilter, _ dashboard.Dimension, from, _ time.Time) ([]dashboard.DayRow, error) {
	f.scopes = append(f.scopes, s)
	f.daysFrom = from
	return f.days, nil
}

func (f *storyFacts) TopFix(_ context.Context, s dashboard.ReadScope) (*dashboard.FixLever, error) {
	f.scopes = append(f.scopes, s)
	return f.fix, nil
}

func assertOneScope(t *testing.T, got []dashboard.ReadScope, want dashboard.ReadScope) {
	t.Helper()
	if len(got) == 0 {
		t.Fatal("no fact read")
	}
	for _, g := range got {
		if g.TenantID != want.TenantID || g.Assets != want.Assets || g.CampaignViewer != want.CampaignViewer {
			t.Fatalf("a read used another scope: %+v", g)
		}
	}
}

func richFacts() *storyFacts {
	return &storyFacts{
		ctemFacts:    ctemFacts{within: 60, slaDen: 100, disc: dashboard.DiscoveryCounts{Tracked: 200, Covered: 150}},
		priorityOpen: 31,
		// 9 KEV: 2 P0 critical, 3 P1 high, 4 P3 low -> P0-P1 5, points 16+12+4 = 32.
		kevByClass: []dashboard.CountRow{{Keys: []string{"P0", "critical"}, Count: 2}, {Keys: []string{"P1", "high"}, Count: 3}, {Keys: []string{"P3", "low"}, Count: 4}},
		// 10 breached P0-P1: 1 P0, 9 P1 -> points 8+36 = 44.
		brByClass: []dashboard.CountRow{{Keys: []string{"P0", "high"}, Count: 1}, {Keys: []string{"P1", "high"}, Count: 9}},
		fix:       &dashboard.FixLever{SuggestionID: shared.NewID(), Title: "Upgrade openssl to 3.0.15", Findings: 27, Assets: 14, PriorityOpen: 12, Points: 70},
		due:       4, past: 10, kevOpen: 9,
		days: []dashboard.DayRow{{Opened: 5, Fixed: 12, NetDelta: -9}, {Opened: 3, Fixed: 1, NetDelta: 2}},
	}
}

func TestLevers_RankedByPointsWithExactEffects(t *testing.T) {
	facts := richFacts()
	s := NewService(nil, nil, facts, nil)
	scope := restrictedScope()
	v := s.widget(context.Background(), 0, ctemWidget("exposure.levers", "levers", 0), true, scope)
	if v.State != StateReady || v.Shape != dashboard.ShapeLevers || v.Levers == nil {
		t.Fatalf("state %s shape %s levers %v", v.State, v.Shape, v.Levers)
	}
	assertOneScope(t, facts.scopes, scope)
	ls := v.Levers.Levers
	// Coverage 75 % is under target: two point levers, then the blind spot.
	if len(ls) != 3 || ls[0].Kind != LeverOneFix || ls[1].Kind != LeverSLABreached || ls[2].Kind != LeverBlindSpot {
		t.Fatalf("levers %+v", ls)
	}
	fix := ls[0]
	if fix.Count != 27 || *fix.Assets != 14 || fix.Effect.Before != 31 || fix.Effect.After != 19 || fix.Drill != drillSuggestions || fix.Title == "" {
		t.Errorf("one fix %+v", fix)
	}
	sla := ls[1]
	// Within SLA 60 / 100 -> 60 / (100 - 10).
	if sla.Count != 10 || sla.Points != 44 || sla.Effect.Before != 60 || sla.Effect.After != 66.7 {
		t.Errorf("sla lever %+v", sla)
	}
	if sla.Drill != drillHref(dashboard.WidgetFilter{SLAState: []string{"breached"}, PriorityClass: []string{"P0", "P1"}}) {
		t.Errorf("sla drill %s", sla.Drill)
	}
	blind := ls[2]
	if blind.Count != 50 || blind.Effect.Before != 75 || blind.Effect.After != 100 || blind.Drill != drillUncovered {
		t.Errorf("blind spot %+v", blind)
	}
}

func TestLevers_KEVEffectAndNoBlindSpotWhenCovered(t *testing.T) {
	facts := richFacts()
	facts.fix = nil
	facts.disc = dashboard.DiscoveryCounts{Tracked: 100, Covered: 95}
	s := NewService(nil, nil, facts, nil)
	lv, err := s.levers(context.Background(), restrictedScope())
	if err != nil {
		t.Fatal(err)
	}
	if len(lv.Levers) != 2 || lv.Levers[0].Kind != LeverSLABreached || lv.Levers[1].Kind != LeverKEVOpen {
		t.Fatalf("levers %+v", lv.Levers)
	}
	kev := lv.Levers[1]
	// Fixing the 9 KEV findings removes their 5 P0-P1: 31 -> 26.
	if kev.Count != 9 || kev.Points != 32 || kev.Effect.Metric != "exposure.priority_open" || kev.Effect.After != 26 || !strings.Contains(kev.Drill, "is_in_kev=true") {
		t.Errorf("kev lever %+v", kev)
	}
}

func TestLevers_NothingToDo(t *testing.T) {
	facts := &storyFacts{ctemFacts: ctemFacts{disc: dashboard.DiscoveryCounts{}}}
	s := NewService(nil, nil, facts, nil)
	lv, err := s.levers(context.Background(), orgScope(shared.NewID()))
	if err != nil {
		t.Fatal(err)
	}
	if len(lv.Levers) != 0 {
		t.Fatalf("levers %+v", lv.Levers)
	}
}

// More found than fixed, and still fewer open: findings accepted or marked as
// false alarms leave the open count too.
func TestNetChange_IsNotFoundMinusFixed(t *testing.T) {
	facts := richFacts()
	facts.days = []dashboard.DayRow{{Day: time.Now().UTC(), Opened: 6, Fixed: 2, NetDelta: -3}}
	s := NewService(nil, nil, facts, nil)
	b, err := s.brief(context.Background(), orgScope(shared.NewID()))
	if err != nil {
		t.Fatal(err)
	}
	if b.Items[0].Kind != BriefChange || b.Items[0].Variant != VariantDown || b.Items[0].Chips[5].Value != 7 {
		t.Errorf("brief %+v", b.Items[0])
	}
	v := s.widget(context.Background(), 0, ctemWidget("flow.new_vs_fixed", "diverging", 0), true, orgScope(shared.NewID()))
	if v.Series == nil || v.Series.Totals["net"] != -3 || v.Series.Totals["opened"] != 6 {
		t.Errorf("flow %s %+v", v.Reason, v.Series)
	}
}

// Five old findings reopened, nothing new and nothing fixed: five more open,
// said as five reopened, never as "finding faster than fixing".
func TestNetChange_SaysReopened(t *testing.T) {
	facts := richFacts()
	facts.days = []dashboard.DayRow{{Day: time.Now().UTC(), Reopened: 5, NetDelta: 5}}
	s := NewService(nil, nil, facts, nil)
	b, err := s.brief(context.Background(), orgScope(shared.NewID()))
	if err != nil {
		t.Fatal(err)
	}
	c := b.Items[0]
	if c.Kind != BriefChange || c.Variant != VariantUp || c.Chips[2] != (BriefChip{Key: "reopened", Value: 5}) || c.Chips[5].Value != 0 {
		t.Errorf("brief %+v", c)
	}
	v := s.widget(context.Background(), 0, ctemWidget("flow.new_vs_fixed", "diverging", 0), true, orgScope(shared.NewID()))
	if v.Series == nil || v.Series.Totals["net"] != 5 || v.Series.Totals["reopened"] != 5 {
		t.Errorf("flow %s %+v", v.Reason, v.Series)
	}
}

// Each cause of the change is told apart: 2 reopened, 3 held, 1 no longer held
// and 1 accepted give one fewer open.
func TestNetChange_TellsReopenedAndHeldApart(t *testing.T) {
	facts := richFacts()
	facts.days = []dashboard.DayRow{{Day: time.Now().UTC(), Reopened: 2, Held: 3, Released: 1, NetDelta: -1}}
	b, err := NewService(nil, nil, facts, nil).brief(context.Background(), orgScope(shared.NewID()))
	if err != nil {
		t.Fatal(err)
	}
	want := []BriefChip{{Key: "opened"}, {Key: "fixed"}, {Key: "reopened", Value: 2}, {Key: "held", Value: 3}, {Key: "released", Value: 1}, {Key: "closed_otherwise", Value: 1}}
	if !slices.Equal(b.Items[0].Chips, want) {
		t.Errorf("chips %+v, want %+v", b.Items[0].Chips, want)
	}
}

// A period that began before reopened and held findings were recorded says from
// when its figure is complete; a later one says nothing.
func TestChangeKnownSince(t *testing.T) {
	yesterday, lastYear := time.Now().UTC().AddDate(0, 0, -1), time.Now().UTC().AddDate(-1, 0, 0)
	facts := richFacts()
	s := NewService(nil, nil, facts, nil)
	show := func(w dashboard.Widget) WidgetValue {
		return s.widget(context.Background(), 0, w, true, orgScope(shared.NewID()))
	}
	compared := func(w dashboard.Widget) dashboard.Widget {
		w.Config["data"].(map[string]any)["time"] = map[string]any{"compare": string(dashboard.ComparePreviousPeriod)}
		return w
	}
	for _, w := range []dashboard.Widget{
		ctemWidget("flow.new_vs_fixed", "diverging", 0),
		ctemWidget("brief.weekly", "brief", 0),
		compared(ctemWidget("exposure.kpis", "kpi", 0)),
	} {
		for _, tc := range []struct {
			name        string
			known, want *time.Time
		}{{"recorded always", nil, nil}, {"recorded before the period", &lastYear, nil}, {"recorded within the period", &yesterday, &yesterday}} {
			facts.changeKnown = tc.known
			if v := show(w); v.State != StateReady || v.ChangeKnownSince != tc.want {
				t.Errorf("%s, %s: state %s (%s), since %v, want %v", v.Metric, tc.name, v.State, v.Reason, v.ChangeKnownSince, tc.want)
			}
		}
	}
	// A figure that does not follow the open count back says nothing.
	facts.changeKnown = &yesterday
	if v := show(ctemWidget("exposure.levers", "levers", 0)); v.ChangeKnownSince != nil {
		t.Errorf("levers: since %v", v.ChangeKnownSince)
	}
}

func TestBrief_DeterministicSentences(t *testing.T) {
	facts := richFacts()
	s := NewService(nil, nil, facts, nil)
	now := time.Date(2026, 10, 29, 10, 30, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	scope := restrictedScope()
	v := s.widget(context.Background(), 0, ctemWidget("brief.weekly", "brief", 0), true, scope)
	if v.State != StateReady || v.Brief == nil {
		t.Fatalf("state %s brief %v", v.State, v.Brief)
	}
	assertOneScope(t, facts.scopes, scope)
	if want := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC); !facts.daysFrom.Equal(want) || !v.Brief.Since.Equal(want) {
		t.Errorf("window from %s since %s", facts.daysFrom, v.Brief.Since)
	}
	items := v.Brief.Items
	if len(items) != 3 || items[0].Kind != BriefChange || items[1].Kind != BriefLever || items[2].Kind != BriefSLADue {
		t.Fatalf("items %+v", items)
	}
	if items[0].Variant != VariantDown || items[0].Chips[0].Value != 8 || items[0].Chips[1].Value != 13 {
		t.Errorf("change %+v", items[0])
	}
	// 8 found, 13 fixed, 7 fewer open: 2 left without a fix.
	if c := items[0].Chips; len(c) != 6 || c[5].Key != "closed_otherwise" || c[5].Value != 2 {
		t.Errorf("chips %+v", c)
	}
	for _, c := range items[0].Chips {
		if c.Drill != "" {
			t.Errorf("a flow chip links to %s", c.Drill)
		}
	}
	if items[1].Lever == nil || items[1].Lever.Kind != LeverOneFix || items[1].Chips[0].Drill != drillSuggestions {
		t.Errorf("lever %+v", items[1])
	}
	due := items[2].Chips
	if due[0].Value != 4 || due[0].Drill != drillHref(dashboard.WidgetFilter{SLAState: []string{"warning"}, PriorityClass: []string{"P0", "P1", "P2"}}) ||
		due[1].Value != 10 || due[1].Drill != drillHref(dashboard.WidgetFilter{SLAState: []string{"breached"}, PriorityClass: []string{"P0", "P1", "P2"}}) {
		t.Errorf("sla chips %+v", due)
	}
}

func TestBrief_QuietAndKEVFallback(t *testing.T) {
	facts := &storyFacts{}
	s := NewService(nil, nil, facts, nil)
	b, err := s.brief(context.Background(), orgScope(shared.NewID()))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Items) != 1 || b.Items[0].Kind != BriefQuiet {
		t.Fatalf("quiet %+v", b.Items)
	}
	facts.kevOpen = 3
	b, err = s.brief(context.Background(), orgScope(shared.NewID()))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Items) != 1 || b.Items[0].Kind != BriefKEV || b.Items[0].Chips[0].Value != 3 {
		t.Fatalf("kev %+v", b.Items)
	}
}

func TestKPIs_FiveTilesFromTheSinglePaths(t *testing.T) {
	facts := richFacts()
	s := NewService(nil, nil, facts, nil)
	scope := restrictedScope()
	w := ctemWidget("exposure.kpis", "kpi", 0)
	w.Config["data"].(map[string]any)["time"] = map[string]any{"range": "30d", "compare": "previous_period"}
	v := s.widget(context.Background(), 0, w, true, scope)
	if v.State != StateReady || v.KPIs == nil {
		t.Fatalf("state %s reason %s kpis %v", v.State, v.Reason, v.KPIs)
	}
	assertOneScope(t, facts.scopes, scope)
	ts := v.KPIs.Tiles
	keys := []string{KPIPriorityOpen, KPIKEVOpen, KPISLAWithin, KPITimeToFix, KPICoverage}
	if len(ts) != len(keys) {
		t.Fatalf("tiles %+v", ts)
	}
	for i, k := range keys {
		if ts[i].Key != k {
			t.Fatalf("tile %d is %s, want %s", i, ts[i].Key, k)
		}
	}
	if *ts[0].Value != 31 || ts[0].Drill != drillHref(dashboard.WidgetFilter{PriorityClass: []string{"P0", "P1"}}) {
		t.Errorf("priority tile %+v", ts[0])
	}
	if *ts[1].Value != 9 || ts[2].Value == nil || *ts[2].Value != 60 {
		t.Errorf("kev %+v sla %+v", ts[1], ts[2])
	}
	// No fixes in the window: not measured, never zero.
	if ts[3].State != StateNotMeasured || ts[3].Reason != ReasonTooFewFixed || ts[3].Value != nil {
		t.Errorf("time to fix %+v", ts[3])
	}
	if *ts[4].Value != 75 || ts[4].Drill != drillUncovered {
		t.Errorf("coverage %+v", ts[4])
	}
}

// The parts a tile splits into come from the reads the strip already makes,
// add up to what they split, and open the list they count.
func TestKPIs_PartsAddUpAndLinkToTheirLists(t *testing.T) {
	facts := richFacts()
	s := NewService(nil, nil, facts, nil)
	k, err := s.kpis(context.Background(), orgScope(shared.NewID()), newWindow(time.Now(), dashboard.WidgetTime{}), false)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Tiles[0].Parts
	if len(p) != 2 || p[0].Key != "P0" || p[0].Value != 10 || p[1].Key != "P1" || p[1].Value != 21 {
		t.Fatalf("priority parts %+v", p)
	}
	if float64(p[0].Value+p[1].Value) != *k.Tiles[0].Value {
		t.Errorf("parts do not add up to %v: %+v", *k.Tiles[0].Value, p)
	}
	if p[0].Drill != drillHref(dashboard.WidgetFilter{PriorityClass: []string{"P0"}}) {
		t.Errorf("P0 drill %q", p[0].Drill)
	}
	want := []KPIPart{{Key: KPIPartBreached, Value: 40, Drill: drillHref(dashboard.WidgetFilter{SLAState: []string{"breached"}})}}
	if !slices.Equal(k.Tiles[2].Parts, want) {
		t.Errorf("sla parts %+v", k.Tiles[2].Parts)
	}
	want = []KPIPart{{Key: KPIPartUncovered, Value: 50, Drill: drillUncovered}}
	if !slices.Equal(k.Tiles[4].Parts, want) {
		t.Errorf("coverage parts %+v", k.Tiles[4].Parts)
	}
}

// Nothing measured: a ratio has no part. A count of nothing is still a count,
// so the priority parts are there and are zero.
func TestKPIs_NoPartsWithoutDenominators(t *testing.T) {
	s := NewService(nil, nil, &storyFacts{}, nil)
	k, err := s.kpis(context.Background(), orgScope(shared.NewID()), newWindow(time.Now(), dashboard.WidgetTime{}), false)
	if err != nil {
		t.Fatal(err)
	}
	for i, tile := range k.Tiles {
		if i == 0 {
			if len(tile.Parts) != 2 || tile.Parts[0].Value != 0 || tile.Parts[1].Value != 0 {
				t.Errorf("%s parts %+v, want P0 and P1 at zero", tile.Key, tile.Parts)
			}
			continue
		}
		if len(tile.Parts) != 0 {
			t.Errorf("%s has parts %+v", tile.Key, tile.Parts)
		}
	}
}

func TestKPIs_NotMeasuredWithoutDenominators(t *testing.T) {
	facts := &storyFacts{}
	s := NewService(nil, nil, facts, nil)
	k, err := s.kpis(context.Background(), orgScope(shared.NewID()), newWindow(time.Now(), dashboard.WidgetTime{}), false)
	if err != nil {
		t.Fatal(err)
	}
	if k.Tiles[2].State != StateNotMeasured || k.Tiles[2].Value != nil || k.Tiles[4].State != StateNotMeasured || k.Tiles[4].Value != nil {
		t.Errorf("tiles %+v", k.Tiles)
	}
}

// A tile's link opens the list of what the tile counts: the tiles count the
// work, so their links leave informational findings out whatever the reader's
// own preference, and the within-SLA tile opens the findings within their
// SLA, not the ones past it.
func TestKPIs_TilesLinkToWhatTheyCount(t *testing.T) {
	s := NewService(nil, nil, richFacts(), nil)
	k, err := s.kpis(context.Background(), orgScope(shared.NewID()), newWindow(time.Now(), dashboard.WidgetTime{}), false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		KPIPriorityOpen: "/findings?informational=false&priority_class=P0,P1&state=open",
		KPIKEVOpen:      "/findings?informational=false&is_in_kev=true&state=open",
		KPISLAWithin:    "/findings?informational=false&sla_status=on_track,warning&state=open",
	}
	seen := 0
	for _, tile := range k.Tiles {
		w, ok := want[tile.Key]
		if !ok {
			continue
		}
		seen++
		if tile.Drill != w {
			t.Errorf("%s drill = %q, want %q", tile.Key, tile.Drill, w)
		}
	}
	if seen != len(want) {
		t.Errorf("tiles %+v", k.Tiles)
	}
}

func TestMask_AssetPartsNeedAssetsRead(t *testing.T) {
	facts := richFacts()
	s := NewService(nil, nil, facts, nil)
	scope := restrictedScope()
	d := &DashboardData{Widgets: []WidgetValue{
		s.widget(context.Background(), 0, ctemWidget("exposure.levers", "levers", 0), true, scope),
		s.widget(context.Background(), 1, ctemWidget("exposure.kpis", "kpi", 0), true, scope),
	}}
	findingsOnly := dashboardapp.Caller{Has: func(p string) bool { return p == permission.FindingsRead.String() }}
	maskForbidden(d, findingsOnly)
	for _, l := range d.Widgets[0].Levers.Levers {
		if l.Kind == LeverBlindSpot {
			t.Error("blind spot lever shown without assets:read")
		}
	}
	cov := d.Widgets[1].KPIs.Tiles[4]
	if cov.State != StateUnsupported || cov.Reason != ReasonForbidden || cov.Value != nil || cov.Drill != "" {
		t.Errorf("coverage tile %+v", cov)
	}
	if d.Widgets[1].KPIs.Tiles[0].Value == nil {
		t.Error("a findings tile was masked")
	}

	// Without findings:read the whole widget is masked.
	d2 := &DashboardData{Widgets: []WidgetValue{s.widget(context.Background(), 0, ctemWidget("brief.weekly", "brief", 0), true, scope)}}
	maskForbidden(d2, dashboardapp.Caller{Has: func(string) bool { return false }})
	if d2.Widgets[0].State != StateUnsupported || d2.Widgets[0].Brief != nil {
		t.Errorf("brief not masked %+v", d2.Widgets[0])
	}
}
