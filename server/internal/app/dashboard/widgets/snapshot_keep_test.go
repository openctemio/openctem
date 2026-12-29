package widgets

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	dashboardapp "github.com/openctemio/openctem/server/internal/app/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// slaFacts answers the "within SLA" share, and fails it for the priorities
// in down.
type slaFacts struct {
	builtFacts
	num   int64
	down  map[string]bool
	mu    sync.Mutex
	reads int
}

func (f *slaFacts) HasFindings(context.Context, dashboard.ReadScope) (bool, error) { return true, nil }

func (f *slaFacts) OutOfScopeOpen(context.Context, dashboard.ReadScope) (dashboard.OutOfScopeCounts, error) {
	return dashboard.OutOfScopeCounts{}, nil
}

func (f *slaFacts) SLAWithin(_ context.Context, _ dashboard.ReadScope, w dashboard.WidgetFilter) (num, den int64, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	for _, p := range w.PriorityClass {
		if f.down[p] {
			return 0, 0, context.DeadlineExceeded
		}
	}
	return f.num, 100, nil
}

// keyedSnapshots is one stored snapshot and the scope key of the reader.
type keyedSnapshots struct {
	storedSnapshots
	key string
}

func (f *keyedSnapshots) ScopeFingerprint(context.Context, shared.ID, shared.ID, *shared.DataScope, bool) (string, error) {
	return f.key, nil
}

func slaWidget(id, priority string) dashboard.Widget {
	return dashboard.Widget{WidgetType: "metric", W: 3, H: 2, Config: map[string]any{
		"v": 2, "id": id, "data": map[string]any{"kind": "metric", "metric": "sla.within",
			"filter": map[string]any{"priority_class": []any{priority}}},
		"viz": map[string]any{"type": "progress"},
	}}
}

// keepRig is a dashboard with two widgets (P0 and P1) of one reader.
type keepRig struct {
	t     *testing.T
	facts *slaFacts
	snaps *keyedSnapshots
	now   time.Time
	svc   *Service
	dash  *dashboard.Dashboard
	c     dashboardapp.Caller
}

func newKeepRig(t *testing.T, personal bool) *keepRig {
	t.Helper()
	tenant, user := shared.NewID(), shared.NewID()
	ws := []dashboard.Widget{slaWidget("w_p0", "P0"), slaWidget("w_p1", "P1")}
	d, err := dashboard.NewOrgDashboard(tenant, "CTEM", "", 4, ws)
	if personal {
		d, err = dashboard.NewDashboard(tenant, user, "Mine", "", 4, ws)
	}
	if err != nil {
		t.Fatal(err)
	}
	r := &keepRig{t: t, dash: d, c: dashboardapp.Caller{TenantID: tenant, UserID: user}, now: time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)}
	built := r.now.Add(-24 * time.Hour)
	r.facts = &slaFacts{builtFacts: builtFacts{builtAt: &built}, num: 80, down: map[string]bool{}}
	r.snaps = &keyedSnapshots{key: "restricted:a"}
	r.svc = &Service{facts: r.facts, snapshots: r.snaps, limiter: newLimiter(50, 50, 50), logger: logger.NewNop(), now: func() time.Time { return r.now }}
	return r
}

type keptWidget struct {
	ID        string      `json:"id"`
	State     string      `json:"state"`
	Reason    string      `json:"reason"`
	Ratio     *RatioValue `json:"ratio"`
	FiguresAt *time.Time  `json:"figures_at"`
}

// read opens the dashboard (or refreshes it) and returns what the reader
// gets, as JSON gives it.
func (r *keepRig) read(force bool) (map[string]keptWidget, *DashboardData) {
	r.t.Helper()
	out, err := r.svc.read(context.Background(), r.c, r.dash, orgScope(r.c.TenantID), force)
	if err != nil {
		r.t.Fatal(err)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		r.t.Fatal(err)
	}
	var got struct {
		Widgets []keptWidget `json:"widgets"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		r.t.Fatal(err)
	}
	m := map[string]keptWidget{}
	for _, w := range got.Widgets {
		m[w.ID] = w
	}
	return m, out
}

func (r *keepRig) wantFigure(w keptWidget, num int64) {
	r.t.Helper()
	if w.State != StateReady || w.Ratio == nil || w.Ratio.Num != num {
		r.t.Fatalf("%s = %s (%s) %+v, want ready with %d", w.ID, w.State, w.Reason, w.Ratio, num)
	}
}

// One widget runs out of time: its last good figure stays and says when it
// is from once it is older than the schedule; the others are new.
func TestSnapshot_FailedWidgetKeepsItsLastFigure(t *testing.T) {
	r := newKeepRig(t, false)
	first := r.now
	r.read(true)

	// Within the hour of the schedule: kept, without a time of its own.
	r.now = first.Add(30 * time.Minute)
	r.facts.num, r.facts.down["P0"] = 90, true
	got, _ := r.read(true)
	r.wantFigure(got["w_p0"], 80)
	r.wantFigure(got["w_p1"], 90)
	if got["w_p0"].FiguresAt != nil {
		t.Errorf("a figure of 30 minutes on an hourly schedule has a time: %v", got["w_p0"].FiguresAt)
	}

	// Past it: the time of the first computation, also after more failures
	// and when the stored result is opened.
	r.now = first.Add(65 * time.Minute)
	r.read(true)
	r.now = first.Add(70 * time.Minute)
	for _, force := range []bool{true, false} {
		got, out := r.read(force)
		r.wantFigure(got["w_p0"], 80)
		if at := got["w_p0"].FiguresAt; at == nil || !at.Equal(first) {
			t.Errorf("force %v: kept figure is from %v, want %v", force, at, first)
		}
		if got["w_p1"].FiguresAt != nil || !out.ComputedAt.Equal(r.now) {
			t.Errorf("force %v: the new figure: time %v, dashboard %v", force, got["w_p1"].FiguresAt, out.ComputedAt)
		}
	}

	// It answers again: the new figure, no time of its own.
	r.facts.down["P0"] = false
	got, _ = r.read(true)
	r.wantFigure(got["w_p0"], 90)
	if got["w_p0"].FiguresAt != nil {
		t.Error("a figure just computed still has an older time")
	}
}

// Nothing could be computed: the dashboard keeps the time of its figures.
func TestSnapshot_AllWidgetsFailedKeepsTheTime(t *testing.T) {
	r := newKeepRig(t, false)
	first := r.now
	r.read(true)
	r.now = first.Add(3 * time.Hour)
	r.facts.down["P0"], r.facts.down["P1"] = true, true
	got, out := r.read(true)
	r.wantFigure(got["w_p0"], 80)
	r.wantFigure(got["w_p1"], 80)
	if !out.ComputedAt.Equal(first) || !r.snaps.snap.ComputedAt.Equal(first) {
		t.Errorf("computed_at = %v (stored %v), want %v", out.ComputedAt, r.snaps.snap.ComputedAt, first)
	}
}

// A result stamped while the clock ran ahead gives its figures no time that
// has not come yet.
func TestSnapshot_KeptFigureIsNeverFromTheFuture(t *testing.T) {
	r := newKeepRig(t, false)
	r.read(true)
	r.now = r.now.Add(-3 * time.Hour)
	r.facts.down["P0"], r.facts.down["P1"] = true, true
	if _, out := r.read(false); out.ComputedAt.After(r.now) {
		t.Errorf("computed_at %v is after now %v", out.ComputedAt, r.now)
	}
}

// Without an earlier figure the widget says it could not be loaded.
func TestSnapshot_FailedWidgetWithoutEarlierFigure(t *testing.T) {
	r := newKeepRig(t, false)
	r.facts.down["P0"] = true
	got, _ := r.read(false)
	if w := got["w_p0"]; w.State != StateError || w.Reason != ReasonTimeout || w.Ratio != nil {
		t.Errorf("w_p0 = %+v, want error timeout", w)
	}
	r.wantFigure(got["w_p1"], 80)
}

// After a failure the next try comes in minutes, further away each time, not
// at the same moment for every dashboard, and never on a page view.
func TestSnapshot_RetryDistance(t *testing.T) {
	r := newKeepRig(t, false)
	r.read(true)
	if d := r.snaps.snap.NextRefreshAt.Sub(r.now); d != time.Hour {
		t.Fatalf("next refresh of a good result in %v, want 1h", d)
	}
	r.facts.down["P0"] = true
	for i, want := range []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute} {
		r.read(true)
		if d := r.snaps.snap.NextRefreshAt.Sub(r.now); d < want || d > want+want/4 {
			t.Errorf("failure %d: next try in %v, want %v to %v", i+1, d, want, want+want/4)
		}
	}
	for range 60 {
		r.read(true)
	}
	if d := r.snaps.snap.NextRefreshAt.Sub(r.now); d <= 0 || d > time.Hour {
		t.Errorf("after many failures the next try is in %v, want within the schedule", d)
	}
	// Good again: the schedule, and the distance starts over.
	r.facts.down["P0"] = false
	r.read(true)
	if d := r.snaps.snap.NextRefreshAt.Sub(r.now); d != time.Hour {
		t.Errorf("next refresh after it works again in %v, want 1h", d)
	}
	r.facts.down["P0"] = true
	at := map[time.Duration]bool{}
	for range 20 {
		r.facts.down["P0"] = false
		r.read(true)
		r.facts.down["P0"] = true
		r.read(true)
		d := r.snaps.snap.NextRefreshAt.Sub(r.now)
		if d < 5*time.Minute || d > 7*time.Minute {
			t.Fatalf("first failure after a good result: next try in %v", d)
		}
		at[d] = true
	}
	if len(at) < 2 {
		t.Error("every dashboard would try again at the same moment")
	}
}

// Many people opening a dashboard whose widget failed read the stored result.
func TestSnapshot_OpeningAfterAFailureComputesNothing(t *testing.T) {
	r := newKeepRig(t, false)
	r.facts.down["P0"] = true
	r.read(false)
	reads := r.facts.reads
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			if _, err := r.svc.read(context.Background(), r.c, r.dash, orgScope(r.c.TenantID), false); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if r.facts.reads != reads || r.snaps.puts != 1 {
		t.Errorf("40 page views made %d reads and %d stores, want none", r.facts.reads-reads, r.snaps.puts-1)
	}
}

// A dashboard refreshed on request only is not computed on its own after a
// failure.
func TestSnapshot_ManualIsNotRetried(t *testing.T) {
	r := newKeepRig(t, false)
	r.svc.settings = manualSettings{}
	r.facts.down["P0"] = true
	r.read(true)
	if at := r.snaps.snap.NextRefreshAt; at != nil {
		t.Errorf("manual dashboard has a next refresh %v", at)
	}
}

type manualSettings struct{ dashboardapp.SettingsStore }

func (manualSettings) GetDashboardSettings(context.Context, string) (*tenantdom.DashboardSettings, error) {
	return &tenantdom.DashboardSettings{DefaultRefreshSchedule: string(dashboard.IntervalManual)}, nil
}

// A figure of one scope is never kept for another: the owner's access
// changed, or changed while computing.
func TestSnapshot_KeptFigureNeverCrossesScopes(t *testing.T) {
	r := newKeepRig(t, true)
	r.read(true)
	r.facts.num = 12
	r.facts.down["P0"] = true

	for _, force := range []bool{true, false} {
		r.snaps.key = "restricted:b"
		got, _ := r.read(force)
		if w := got["w_p0"]; w.State != StateError || w.Ratio != nil {
			t.Fatalf("force %v: figure of another scope shown: %+v", force, w)
		}
		if strings.Contains(string(r.snaps.snap.Data), `"num":80`) {
			t.Fatalf("force %v: figure of another scope stored: %s", force, r.snaps.snap.Data)
		}
		r.wantFigure(got["w_p1"], 12)
	}

	// Another tenant, owner or kind under the same key: never either.
	for name, change := range map[string]func(*dashboard.Snapshot){
		"tenant": func(s *dashboard.Snapshot) { s.TenantID = shared.NewID() },
		"owner":  func(s *dashboard.Snapshot) { s.OwnerID = shared.NewID() },
		"kind":   func(s *dashboard.Snapshot) { s.Kind = dashboard.KindOrganization },
	} {
		r = newKeepRig(t, true)
		r.read(true)
		change(r.snaps.snap)
		r.facts.down["P0"] = true
		if got, _ := r.read(true); got["w_p0"].State != StateError || got["w_p0"].Ratio != nil {
			t.Errorf("figure of another %s shown: %+v", name, got["w_p0"])
		}
	}
}

// Moving a widget keeps its figure; asking another question does not.
func TestSnapshot_LayoutChange(t *testing.T) {
	r := newKeepRig(t, false)
	r.read(true)
	r.facts.down["P0"], r.facts.down["P2"] = true, true

	moved := []dashboard.Widget{slaWidget("w_p1", "P1"), slaWidget("w_p0", "P0")}
	moved[1].W = 4
	d, err := dashboard.NewOrgDashboard(r.c.TenantID, "CTEM", "", 4, moved)
	if err != nil {
		t.Fatal(err)
	}
	r.dash = d
	r.snaps.snap.OwnerID = d.UserID()
	got, out := r.read(false)
	r.wantFigure(got["w_p0"], 80)
	if out.Widgets[1].ID != "w_p0" || out.Widgets[1].Index != 1 {
		t.Errorf("kept widget %s at index %d, want w_p0 at 1", out.Widgets[1].ID, out.Widgets[1].Index)
	}

	d, err = dashboard.NewOrgDashboard(r.c.TenantID, "CTEM", "", 4, []dashboard.Widget{slaWidget("w_p0", "P2"), slaWidget("w_p1", "P1")})
	if err != nil {
		t.Fatal(err)
	}
	r.dash = d
	if got, _ := r.read(false); got["w_p0"].State != StateError || got["w_p0"].Ratio != nil {
		t.Errorf("the figure of P0 is shown for P2: %+v", got["w_p0"])
	}
}
