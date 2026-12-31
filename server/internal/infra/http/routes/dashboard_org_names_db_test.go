package routes

// Organization dashboards: totals are the organization's for every viewer,
// names (findings, assets, fixes, campaigns, attack paths) are only the ones
// this viewer may open. Spec: docs/specs/dashboard-names-by-viewer.md.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	namesTitleB    = "names-finding-title-b"
	namesFix       = "names-fix-title"
	namesCampaignA = "names-campaign-a"
	namesCampaignB = "names-campaign-b"
)

var namesLayout = []any{
	metricWidget("w_open", "findings.open", nil),
	metricWidget("w_next", "fix.next", nil),
	metricWidget("w_risk", "sla.at_risk", nil),
	metricWidget("w_paths", "attack_paths.to_crown_jewels", map[string]any{"limit": 5}),
	metricWidget("w_levers", "exposure.levers", nil),
	metricWidget("w_brief", "brief.weekly", nil),
	metricWidget("w_camp", "remediation.campaign_progress", nil),
}

// namedWidgets are the widgets of namesLayout that carry names.
var namedWidgets = []string{"w_next", "w_risk", "w_paths", "w_levers", "w_brief", "w_camp"}

type namesEnv struct {
	*widgetEnv
	org string
}

// newNamesEnv extends the CTEM fixture (two crown jewels, A1 in memberA's
// scope) with a named finding on B1, one fix covering findings on both, a
// campaign on each asset and an out-of-scope finding, then creates one
// organization dashboard.
func newNamesEnv(t *testing.T) *namesEnv {
	t.Helper()
	e := &namesEnv{widgetEnv: newCTEMEnv(t)}
	h := e.h
	ten := h.tenant.String()
	h.exec(`UPDATE findings SET title = $2 WHERE id = $1`, h.findingB.String(), namesTitleB)
	h.exec(`UPDATE findings SET sla_status = 'warning', sla_deadline = now() + interval '1 day'
		WHERE tenant_id = $1 AND (id = $2 OR rule_id = $3)`, ten, h.findingB.String(), ptSca)
	h.exec(`UPDATE findings SET asset_out_of_scope = TRUE WHERE id = $1`, h.findingA.String())
	h.exec(`INSERT INTO remediation_suggestions (id, tenant_id, kind, algorithm, algorithm_version, action_key, key_kind, title,
			identity, finding_ids, member_count, risk_points, confidence, state)
		SELECT $1::uuid, $2, 'new_group', 'test', 1, 'pkg:'||$1::text, 'package', $3, left($1::text, 32),
			array_agg(id), count(*), 50, 0.9, 'proposed'
		FROM findings WHERE id = ANY($4::uuid[])`,
		shared.NewID().String(), ten, namesFix, pq.Array([]string{h.findingA.String(), h.findingB.String()}))
	for name, finding := range map[string]shared.ID{namesCampaignA: h.findingA, namesCampaignB: h.findingB} {
		campaign, task := shared.NewID().String(), shared.NewID().String()
		h.exec(`INSERT INTO remediation_campaigns (id, tenant_id, name, status) VALUES ($1, $2, $3, 'active')`, campaign, ten, name)
		h.exec(`INSERT INTO remediation_actions (id, tenant_id, action_key, kind, title, origin)
			VALUES ($1::uuid, $2, 'manual:'||$1::text, 'manual', 'names task', 'manual')`, task, ten)
		h.exec(`INSERT INTO remediation_tasks (id, tenant_id, action_id, campaign_id, title, member_count, open_count)
			VALUES ($1, $2, $1, $3, 'names task', 1, 1)`, task, ten, campaign)
		h.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source)
			VALUES ($1, $2, $3, 'primary', 'manual')`, ten, task, finding.String())
		// A progress row built on fewer than five tasks is left out for a
		// restricted viewer.
		for range 4 {
			more := shared.NewID().String()
			h.exec(`INSERT INTO remediation_actions (id, tenant_id, action_key, kind, title, origin)
				VALUES ($1::uuid, $2, 'manual:'||$1::text, 'manual', 'names task', 'manual')`, more, ten)
			h.exec(`INSERT INTO remediation_tasks (id, tenant_id, action_id, campaign_id, title, member_count, open_count)
				VALUES ($1, $2, $1, $3, 'names task', 1, 1)`, more, ten, campaign)
		}
	}
	if _, err := postgres.NewDashboardFactsRepository(&postgres.DB{DB: h.db}).RebuildTenant(context.Background(), h.tenant, 100); err != nil {
		t.Fatalf("build facts: %v", err)
	}

	code, body := e.call(h.owner, true, nil, http.MethodPost, "/api/v1/organization/dashboards",
		map[string]any{"name": "Org", "layout": namesLayout})
	if code != http.StatusCreated {
		t.Fatalf("create org = %d %s", code, body)
	}
	var d struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &d)
	e.org = d.ID
	return e
}

// memberPerms is the generous member role plus org view and remediation.
func memberPerms(without ...permission.Permission) []string {
	out := append(append([]string{}, dsMemberPerms...),
		permission.DashboardsOrgView.String(), permission.RemediationRead.String())
	return slices.DeleteFunc(out, func(p string) bool {
		return slices.ContainsFunc(without, func(w permission.Permission) bool { return w.String() == p })
	})
}

// noEntityPerms is a member who may open neither findings, campaigns nor
// attack paths.
func noEntityPerms() []string {
	return memberPerms(permission.FindingsRead, permission.AttackPathsRead, permission.RemediationRead)
}

type namesExit struct {
	raw  string
	data map[string]any
}

// exits are the three ways an organization dashboard's figures leave the
// server.
func (e *namesEnv) exits(t *testing.T, user shared.ID, admin bool, perms []string) map[string]namesExit {
	t.Helper()
	out := map[string]namesExit{}
	base := "/api/v1/organization/dashboards/" + e.org
	for _, req := range []struct{ name, method, path string }{
		{"data", http.MethodGet, base + "/data"},
		{"refresh", http.MethodPost, base + "/refresh"},
		{"home", http.MethodGet, "/api/v1/me/dashboards/home?choice=organization:" + e.org},
	} {
		// Refresh now is limited to once a minute for each person.
		if req.name == "refresh" {
			e.h.exec(`DELETE FROM dash_refresh_requests WHERE tenant_id = $1`, e.h.tenant.String())
		}
		code, raw := e.call(user, admin, perms, req.method, req.path, nil)
		if code != http.StatusOK {
			t.Fatalf("%s = %d %s", req.name, code, raw)
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(raw), &body); err != nil {
			t.Fatal(err)
		}
		if req.name == "home" {
			data, ok := body["data"].(map[string]any)
			if !ok {
				t.Fatalf("home without figures: %s", raw)
			}
			body = data
		}
		out[req.name] = namesExit{raw, body}
	}
	return out
}

func rawWidgets(data map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	list, _ := data["widgets"].([]any)
	for _, x := range list {
		w, _ := x.(map[string]any)
		id, _ := w["id"].(string)
		out[id] = w
	}
	return out
}

func wantShown(t *testing.T, exit, raw string, shown, hidden []string) {
	t.Helper()
	for _, s := range shown {
		if !strings.Contains(raw, s) {
			t.Errorf("%s lost %q", exit, s)
		}
	}
	for _, s := range hidden {
		if strings.Contains(raw, s) {
			t.Errorf("%s shows %q", exit, s)
		}
	}
}

func (e *namesEnv) allNames() []string {
	return []string{namesTitleB, ptSca, dsMarkerAssetA, dsMarkerAssetB, e.h.assetA.String(), e.h.assetB.String(),
		namesCampaignA, namesCampaignB, namesFix}
}

// A read that only hides names needs the campaigns a viewer may see, not
// their progress, which the figures of the organization already hold.
func TestOrgData_HidingNamesComputesNoProgress_DB(t *testing.T) {
	e := newNamesEnv(t)
	h := e.h
	base := "/api/v1/organization/dashboards/" + e.org
	if code, raw := e.call(h.owner, true, nil, http.MethodPost, base+"/refresh", nil); code != http.StatusOK {
		t.Fatalf("refresh = %d %s", code, raw)
	}
	e.lists.campaignProgress.Store(0)
	code, raw := e.call(h.memberA, false, memberPerms(), http.MethodGet, base+"/data", nil)
	if code != http.StatusOK {
		t.Fatalf("data = %d %s", code, raw)
	}
	wantShown(t, "data", raw, []string{namesCampaignA}, []string{namesCampaignB})
	if n := e.lists.campaignProgress.Load(); n != 0 {
		t.Errorf("campaign progress was computed %d times to hide names", n)
	}
}

func TestOrgData_NamesFollowViewer_DB(t *testing.T) {
	e := newNamesEnv(t)
	h := e.h
	// The restricted viewer reads first, so the stored snapshot is the one a
	// restricted read produced.
	for exit, got := range e.exits(t, h.memberA, false, memberPerms()) {
		wantShown(t, exit, got.raw,
			[]string{ptSca, dsMarkerAssetA, namesCampaignA},
			[]string{namesTitleB, dsMarkerAssetB, h.assetB.String(), namesCampaignB, namesFix})
	}
	// What is stored is not filtered: an owner and a full-data member open
	// every name.
	for _, who := range []struct {
		user  shared.ID
		admin bool
	}{{h.owner, true}, {h.memberFull, false}} {
		for exit, got := range e.exits(t, who.user, who.admin, memberPerms()) {
			wantShown(t, exit, got.raw, e.allNames(), nil)
			for id, w := range rawWidgets(got.data) {
				if _, ok := w["names_limited"]; ok {
					t.Errorf("%s: %s is names_limited for a viewer who sees everything", exit, id)
				}
			}
		}
	}
}

func TestOrgData_TotalsOnlyWithoutFindingsRead_DB(t *testing.T) {
	e := newNamesEnv(t)
	h := e.h
	for _, tc := range []struct {
		name  string
		user  shared.ID
		perms []string
	}{
		{"full data without findings:read", h.memberFull, noEntityPerms()},
		{"organization manage only", h.memberFull, []string{permission.DashboardsOrgManage.String(), permission.DashboardRead.String()}},
		{"restricted without findings:read", h.memberA, noEntityPerms()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for exit, got := range e.exits(t, tc.user, false, tc.perms) {
				wantShown(t, exit, got.raw, nil, e.allNames())
				if _, ok := got.data["out_of_scope"]; ok {
					t.Errorf("%s gives the out-of-scope counts", exit)
				}
				ws := rawWidgets(got.data)
				if ws["w_open"]["scalar"] == nil {
					t.Errorf("%s lost the organization total: %v", exit, ws["w_open"])
				}
				if ws["w_next"]["names_limited"] != true {
					t.Errorf("%s: w_next = %v, want names_limited", exit, ws["w_next"])
				}
			}
		})
	}
}

// totals are the figures of a widget with every name and list row removed.
func totals(w map[string]any) string {
	raw, _ := json.Marshal(w)
	var c map[string]any
	_ = json.Unmarshal(raw, &c)
	delete(c, "names_limited")
	delete(c, "figures_at")
	for _, k := range []string{"items", "paths", "category"} {
		if x, ok := c[k].(map[string]any); ok {
			delete(x, "rows")
		}
	}
	strip := func(l any) {
		if m, ok := l.(map[string]any); ok {
			delete(m, "title")
		}
	}
	if x, ok := c["levers"].(map[string]any); ok {
		list, _ := x["levers"].([]any)
		for _, l := range list {
			strip(l)
		}
	}
	if x, ok := c["brief"].(map[string]any); ok {
		list, _ := x["items"].([]any)
		for _, it := range list {
			if m, ok := it.(map[string]any); ok {
				strip(m["lever"])
			}
		}
	}
	out, _ := json.Marshal(c)
	return string(out)
}

func TestOrgData_SameTotalsForAll_DB(t *testing.T) {
	e := newNamesEnv(t)
	h := e.h
	owner := rawWidgets(e.exits(t, h.owner, true, nil)["data"].data)
	member := rawWidgets(e.exits(t, h.memberA, false, memberPerms())["data"].data)
	for _, id := range append([]string{"w_open"}, namedWidgets...) {
		if a, b := totals(owner[id]), totals(member[id]); a != b {
			t.Errorf("%s totals differ:\nowner  %s\nmember %s", id, a, b)
		}
	}
}

// Nothing in the answer counts the rows a viewer does not get, and
// names_limited does not depend on whether a row was left out.
func TestOrgData_NoHiddenRowCount_DB(t *testing.T) {
	e := newNamesEnv(t)
	h := e.h
	keys := func(w map[string]any) string {
		out := make([]string, 0, len(w))
		for k := range w {
			if k != "names_limited" {
				out = append(out, k)
			}
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	owner := rawWidgets(e.exits(t, h.owner, true, nil)["data"].data)
	// memberA does not see the pentest row the campaign tester sees: both are
	// restricted and both are told the same.
	for _, user := range []shared.ID{h.memberA, e.tester} {
		ws := rawWidgets(e.exits(t, user, false, memberPerms())["data"].data)
		for _, id := range namedWidgets {
			if ws[id]["names_limited"] != true {
				t.Errorf("%s: names_limited = %v, want true", id, ws[id]["names_limited"])
			}
			if keys(ws[id]) != keys(owner[id]) {
				t.Errorf("%s keys = %s, owner has %s", id, keys(ws[id]), keys(owner[id]))
			}
		}
		if _, ok := ws["w_open"]["names_limited"]; ok {
			t.Error("a widget without names is names_limited")
		}
	}
}

// A count by group on an organization dashboard never shows a restricted
// viewer a group under five; the total is the one everyone sees.
func TestOrgData_SmallGroupsFold_DB(t *testing.T) {
	e := newNamesEnv(t)
	h := e.h
	code, body := e.call(h.owner, true, nil, http.MethodPost, "/api/v1/organization/dashboards",
		map[string]any{"name": "Groups", "layout": []any{
			metricWidget("w_src", "findings.open", map[string]any{"group_by": []string{"source"}}),
			metricWidget("w_sev", "findings.open", map[string]any{"group_by": []string{"severity"}}),
		}})
	if code != http.StatusCreated {
		t.Fatalf("create org = %d %s", code, body)
	}
	var d struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &d)
	e.org = d.ID

	groups := func(id string, user shared.ID, admin bool, perms []string) (rows []map[string]any, unsplit bool, total float64) {
		c, _ := rawWidgets(e.exits(t, user, admin, perms)["data"].data)[id]["category"].(map[string]any)
		list, _ := c["rows"].([]any)
		for _, x := range list {
			row, _ := x.(map[string]any)
			rows = append(rows, row)
		}
		unsplit, _ = c["unsplit"].(bool)
		total, _ = c["total"].(float64)
		return rows, unsplit, total
	}
	ownerRows, _, ownerTotal := groups("w_src", h.owner, true, nil)
	if len(ownerRows) == 0 || ownerTotal == 0 {
		t.Fatalf("the organization has no groups: %v %v", ownerRows, ownerTotal)
	}
	rows, unsplit, total := groups("w_src", h.memberA, false, memberPerms())
	if total != ownerTotal {
		t.Errorf("total %v, the owner sees %v", total, ownerTotal)
	}
	for _, r := range rows {
		if v, _ := r["value"].(float64); v > 0 && v < 5 {
			t.Errorf("a group of %v is shown: %v", v, r)
		}
	}
	if total < 5 && (!unsplit || len(rows) != 0) {
		t.Errorf("a total of %v is split: %v (unsplit %v)", total, rows, unsplit)
	}
	// Severity is a fixed scale: the same groups for both.
	ownerSeverity, _, _ := groups("w_sev", h.owner, true, nil)
	if severity, unsplit, _ := groups("w_sev", h.memberA, false, memberPerms()); unsplit || asText(severity) != asText(ownerSeverity) {
		t.Errorf("severity folded: %v, the owner sees %v", severity, ownerSeverity)
	}
	// What is stored is not folded.
	if after, _, _ := groups("w_src", h.owner, true, nil); len(after) != len(ownerRows) {
		t.Errorf("the owner's groups changed: %v", after)
	}
}

func asText(rows []map[string]any) string {
	var out []string
	for _, r := range rows {
		out = append(out, fmt.Sprint(r["key"], "=", r["value"]))
	}
	return strings.Join(out, " ")
}
