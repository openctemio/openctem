package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
)

// viewAsset is one affected asset of a seeded alert.
type viewAsset struct {
	kind     threatalert.MatchKind
	internet bool
	crit     string
	product  string
	visible  bool // in the scoped member's data scope
}

// viewFixture seeds alerts as the planner stores them.
type viewFixture struct {
	t      *testing.T
	db     *DB
	repo   *ThreatAlertRepository
	tenant shared.ID
	scope  *shared.DataScope
	n      int
}

func newViewFixture(t *testing.T) *viewFixture {
	t.Helper()
	sdb, db := openBatchDedupDB(t)
	f := &viewFixture{t: t, db: db, repo: NewThreatAlertRepository(db), tenant: seedBatchTenant(t, sdb)}
	user := seedGroupsUser(context.Background(), t, sdb, "emerging-view-"+shared.NewID().String()+".test")
	f.scope = &shared.DataScope{TenantID: f.tenant, UserID: user}
	return f
}

func (f *viewFixture) exec(q string, args ...any) {
	f.t.Helper()
	mustExec(f.t, f.db.DB, q, args...)
}

// alert stores one alert of v over the assets, scored by the domain rule.
func (f *viewFixture) alert(tenantID shared.ID, state threatalert.State, v threatalert.Vuln, assets []viewAsset) string {
	f.t.Helper()
	f.n++
	vuln := fmt.Sprintf("CVE-2095-%05d", f.n)
	level, b := f.expected(v, assets)
	_, tier := threatalert.Score(v, domainAssets(assets), time.Now())
	parts, _ := json.Marshal(b)
	id := shared.NewID().String()
	product := ""
	if len(assets) > 0 {
		product = assets[0].product
	}
	f.exec(`INSERT INTO threat_alerts (id, tenant_id, vuln_id, title, severity, level, tier, ets, ets_breakdown, in_kev, state, state_reason, resolved_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, CASE WHEN $11 = 'resolved' THEN 'fixed' ELSE '' END,
			CASE WHEN $11 = 'resolved' THEN now() - ($12 || ' minutes')::interval END)`,
		id, tenantID.String(), vuln, threatalert.Title(vuln, product), v.Severity, string(level), string(tier), b.Total, string(parts), v.InKEV, string(state), 1000-f.n)
	for i, a := range assets {
		asset := shared.NewID().String()
		f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'host', 'private', 'medium')`,
			asset, tenantID.String(), fmt.Sprintf("view-%d-%d.example.com", f.n, i))
		f.exec(`INSERT INTO threat_alert_assets (tenant_id, alert_id, asset_id, match_kind, internet_facing, criticality, product)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, tenantID.String(), id, asset, string(a.kind), a.internet, a.crit, a.product)
		if a.visible {
			f.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
				f.scope.UserID.String(), tenantID.String(), asset)
		}
	}
	return vuln
}

func domainAssets(in []viewAsset) []threatalert.Asset {
	out := make([]threatalert.Asset, 0, len(in))
	for _, a := range in {
		out = append(out, threatalert.Asset{Kind: a.kind, InternetFacing: a.internet, Criticality: a.crit, Product: a.product})
	}
	return out
}

// expected is what the domain rule gives for exactly these assets.
func (f *viewFixture) expected(v threatalert.Vuln, assets []viewAsset) (threatalert.Level, threatalert.Breakdown) {
	var s tenant.EmergingThreatSettings
	var vm tenant.VulnMatchingSettings
	d := domainAssets(assets)
	b, tier := threatalert.Score(v, d, time.Now())
	return threatalert.LevelFor(b, tier, v, d, s, vm.SeverityPasses(v.Severity)), b
}

func (f *viewFixture) list(scope *shared.DataScope, flt threatalert.ListFilter) ([]threatalert.Alert, int, threatalert.Summary) {
	f.t.Helper()
	flt.Page, flt.PerPage = 1, 200
	items, total, sum, err := f.repo.List(context.Background(), f.tenant, scope, flt)
	if err != nil {
		f.t.Fatal(err)
	}
	return items, total, sum
}

func vulnIDs(items []threatalert.Alert) []string {
	out := make([]string, 0, len(items))
	for _, a := range items {
		out = append(out, a.VulnID)
	}
	return out
}

func sameSet(got, want []string) bool {
	g, w := slices.Clone(got), slices.Clone(want)
	slices.Sort(g)
	slices.Sort(w)
	return slices.Equal(g, w)
}

var (
	kevCritical = threatalert.Vuln{Severity: "critical", InKEV: true}
	confirmedAt = func(visible bool) viewAsset {
		return viewAsset{kind: threatalert.MatchConfirmed, product: "Widget", visible: visible}
	}
	possibleAt = func(visible bool) viewAsset {
		return viewAsset{kind: threatalert.MatchPossible, product: "Gadget", visible: visible}
	}
)

// Every alert a viewer sees is in exactly one tab, the tab follows the hosts
// in the viewer's scope, and every figure equals the list it stands for.
// Requires DATABASE_URL.
func TestEmergingThreatViews_DB(t *testing.T) {
	f := newViewFixture(t)
	likely := confirmedAt(false)
	likely.kind = threatalert.MatchLikely

	confirmed := f.alert(f.tenant, threatalert.StateNew, kevCritical, []viewAsset{confirmedAt(true)})
	likelyOnly := f.alert(f.tenant, threatalert.StateAcknowledged, kevCritical, []viewAsset{likely})
	mixed := f.alert(f.tenant, threatalert.StateNew, kevCritical, []viewAsset{confirmedAt(false), possibleAt(true), possibleAt(false)})
	unsure := f.alert(f.tenant, threatalert.StateRemediating, kevCritical, []viewAsset{possibleAt(true)})
	closedOld := f.alert(f.tenant, threatalert.StateResolved, kevCritical, []viewAsset{confirmedAt(true)})
	closedNew := f.alert(f.tenant, threatalert.StateResolved, kevCritical, []viewAsset{confirmedAt(true)})
	other := seedBatchTenant(t, f.db.DB)
	f.alert(other, threatalert.StateNew, kevCritical, []viewAsset{confirmedAt(false)})

	for _, tc := range []struct {
		name  string
		scope *shared.DataScope
		want  map[threatalert.View][]string
	}{
		{"organization", nil, map[threatalert.View][]string{
			threatalert.ViewAffected: {confirmed, likelyOnly, mixed},
			threatalert.ViewUnsure:   {unsure},
			threatalert.ViewClosed:   {closedNew, closedOld},
		}},
		// likelyOnly has no host in scope; mixed shows only its host of
		// unknown version.
		{"limited scope", f.scope, map[threatalert.View][]string{
			threatalert.ViewAffected: {confirmed},
			threatalert.ViewUnsure:   {mixed, unsure},
			threatalert.ViewClosed:   {closedNew, closedOld},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for view, want := range tc.want {
				items, total, sum := f.list(tc.scope, threatalert.ListFilter{View: view})
				if !sameSet(vulnIDs(items), want) || total != len(want) {
					t.Errorf("%s lists %v (total %d), want %v", view, vulnIDs(items), total, want)
				}
				got := map[threatalert.View]int{threatalert.ViewAffected: sum.Affected, threatalert.ViewUnsure: sum.Unsure, threatalert.ViewClosed: sum.Closed}
				for v, w := range tc.want {
					if got[v] != len(w) {
						t.Errorf("tab %s counts %d while %s is open, want %d", v, got[v], view, len(w))
					}
				}
				if view == threatalert.ViewClosed {
					if !slices.Equal(vulnIDs(items), want) {
						t.Errorf("closed order %v, want newest first %v", vulnIDs(items), want)
					}
					continue
				}
				// The tiles are those of the open tab.
				for name, c := range map[string]struct {
					figure int
					filter threatalert.ListFilter
				}{
					"open":      {sum.Open, threatalert.ListFilter{View: view}},
					"act now":   {sum.Immediate, threatalert.ListFilter{View: view, Level: threatalert.LevelImmediate}},
					"this week": {sum.Digest, threatalert.ListFilter{View: view, Level: threatalert.LevelDigest}},
					"watch":     {sum.Listed, threatalert.ListFilter{View: view, Level: threatalert.LevelListed}},
					"kev":       {sum.KEV, threatalert.ListFilter{View: view, KEVOnly: true}},
					"internet":  {sum.InternetFacing, threatalert.ListFilter{View: view, InternetOnly: true}},
					"untriaged": {sum.New, threatalert.ListFilter{View: view, States: []threatalert.State{threatalert.StateNew}}},
				} {
					if _, n, _ := f.list(tc.scope, c.filter); n != c.figure {
						t.Errorf("%s: tile %q says %d, its list has %d", view, name, c.figure, n)
					}
				}
			}
			// No view: every open alert, as before.
			_, all, _ := f.list(tc.scope, threatalert.ListFilter{States: openStates()})
			if want := len(tc.want[threatalert.ViewAffected]) + len(tc.want[threatalert.ViewUnsure]); all != want {
				t.Errorf("open without a view = %d, want %d", all, want)
			}
		})
	}
}

func openStates() []threatalert.State {
	return []threatalert.State{threatalert.StateNew, threatalert.StateAcknowledged, threatalert.StateRemediating}
}

// A member with a limited scope reads the urgency, score, parts, match,
// product and title that the hosts in scope alone give, in the list, in the
// detail, in the filters and in the counts. The domain rule (Score, LevelFor)
// is the reference, over many random alerts. Requires DATABASE_URL.
func TestEmergingThreatUrgencyInScope_DB(t *testing.T) {
	f := newViewFixture(t)
	rng := rand.New(rand.NewSource(7)) //nolint:gosec // G404: test data
	pick := func(s ...string) string { return s[rng.Intn(len(s))] }
	recent := time.Now().Add(-time.Hour)
	type want struct {
		level  threatalert.Level
		b      threatalert.Breakdown
		hidden bool
	}
	wants := map[string]want{}
	counts := map[threatalert.Level]int{}
	lowered := 0
	for range 250 {
		v := threatalert.Vuln{Severity: pick("critical", "high", "medium", "low", ""), InKEV: rng.Intn(3) == 0,
			SSVCExploitation: pick("", "none", "poc", "active")}
		if e := rng.Float64(); rng.Intn(2) == 0 {
			v.EPSS = &e
		}
		if rng.Intn(2) == 0 {
			v.LastEventAt = &recent
		}
		if rng.Intn(2) == 0 {
			v.CVSSVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		}
		assets := make([]viewAsset, 0, 4)
		for range 1 + rng.Intn(4) {
			a := viewAsset{kind: threatalert.MatchKind(pick("confirmed", "likely", "possible")), internet: rng.Intn(3) == 0,
				crit: pick("critical", "medium"), visible: rng.Intn(2) == 0, product: "Hidden"}
			if a.visible {
				a.product = "Shown"
			}
			assets = append(assets, a)
		}
		id := f.alert(f.tenant, threatalert.StateNew, v, assets)
		var seen []viewAsset
		for _, a := range assets {
			if a.visible {
				seen = append(seen, a)
			}
		}
		if len(seen) == 0 {
			continue
		}
		level, b := f.expected(v, seen)
		wants[id] = want{level, b, len(seen) < len(assets)}
		counts[level]++
		if org, _ := f.expected(v, assets); org != level {
			lowered++
		}
	}
	if lowered < 20 {
		t.Fatalf("only %d alerts differ between scope and organization: the test proves nothing", lowered)
	}

	items, total, sum := f.list(f.scope, threatalert.ListFilter{})
	if total != len(wants) {
		t.Fatalf("scoped list has %d alerts, want %d", total, len(wants))
	}
	if got := map[threatalert.Level]int{threatalert.LevelImmediate: sum.Immediate, threatalert.LevelDigest: sum.Digest, threatalert.LevelListed: sum.Listed}; got[threatalert.LevelImmediate] != counts[threatalert.LevelImmediate] ||
		got[threatalert.LevelDigest] != counts[threatalert.LevelDigest] || got[threatalert.LevelListed] != counts[threatalert.LevelListed] {
		t.Errorf("counts by urgency %v, want %v", got, counts)
	}
	check := func(where string, a threatalert.Alert) {
		t.Helper()
		w := wants[a.VulnID]
		if a.Level != w.level || a.ETS != w.b.Total {
			t.Errorf("%s %s: %s score %d, want %s score %d", where, a.VulnID, a.Level, a.ETS, w.level, w.b.Total)
		}
		if b, ok := a.ScoreParts(); !ok || b.Exposure != w.b.Exposure || b.Confidence != w.b.Confidence || b.Exploitation != w.b.Exploitation {
			t.Errorf("%s %s: parts %+v (%v), want %+v", where, a.VulnID, b, ok, w.b)
		}
		if a.Product != "Shown" || a.Title != threatalert.Title(a.VulnID, "Shown") {
			t.Errorf("%s %s names a product outside the scope: %q %q", where, a.VulnID, a.Product, a.Title)
		}
		if wantTier := threatalert.TierConfirmed; a.Confirmed+a.Likely == 0 && a.Tier == wantTier {
			t.Errorf("%s %s is %s with no confirmed or likely host in scope", where, a.VulnID, a.Tier)
		}
	}
	for _, a := range items {
		check("list", a)
	}
	for _, a := range items[:20] {
		d, err := f.repo.Get(context.Background(), f.tenant, f.scope, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		check("detail", d.Alert)
	}
	// Notices and the digest are decided by the same facts.
	var asked []shared.ID
	for _, a := range items {
		asked = append(asked, a.ID)
	}
	urgent, err := f.repo.ImmediateInScope(context.Background(), f.tenant, f.scope, asked)
	if err != nil || len(urgent) != counts[threatalert.LevelImmediate] {
		t.Fatalf("%d alerts urgent within the scope (%v), want %d", len(urgent), err, counts[threatalert.LevelImmediate])
	}
	for _, a := range urgent {
		check("notice", *a)
	}
	if other, err := f.repo.ImmediateInScope(context.Background(), seedBatchTenant(t, f.db.DB), nil, asked); err != nil || len(other) != 0 {
		t.Fatalf("another organization reads %d of them (%v)", len(other), err)
	}
	f.exec(`UPDATE threat_alerts SET digest_pending = true WHERE tenant_id = $1`, f.tenant.String())
	dg, err := f.repo.DigestSummary(context.Background(), f.tenant, time.Now(), f.scope)
	if err != nil || dg.Immediate != counts[threatalert.LevelImmediate] || dg.Digest != counts[threatalert.LevelDigest] {
		t.Fatalf("digest %+v (%v), want %v", dg, err, counts)
	}
	// Searching for a product outside the scope finds nothing.
	for _, tc := range []struct {
		q    string
		want int
	}{{"Hidden", 0}, {"Shown", len(wants)}} {
		if _, n, _ := f.list(f.scope, threatalert.ListFilter{Search: tc.q}); n != tc.want {
			t.Errorf("searching %q finds %d, want %d", tc.q, n, tc.want)
		}
	}
}
