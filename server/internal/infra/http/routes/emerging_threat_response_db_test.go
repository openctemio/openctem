package routes

// "Start response" on an emerging-threat alert: the gate is the one of
// creating a remediation campaign (findings:remediation:write) plus reading
// the alert; another organization's alert and an alert outside the caller's
// scope answer 404; a start makes one campaign with a task per owner team,
// and a second start shows it instead of making more.

import (
	"context"
	"net/http"
	"testing"

	threatalertapp "github.com/openctemio/openctem/server/internal/app/threatalert"
	"github.com/openctemio/openctem/server/internal/app/threatresponse"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestEmergingThreatResponse_AuthzScopeAndIdempotency_DB(t *testing.T) {
	h := newCampaignTasksHarness(t)
	db := &postgres.DB{DB: h.db}
	log := logger.NewNop()

	// The harness's task and campaign services, behind the alert routes.
	tasks, campaigns := h.taskService, h.campaignService
	alerts := threatalertapp.NewService(postgres.NewThreatAlertRepository(db), nil, log)
	resp := threatresponse.NewService(alerts, postgres.NewThreatAlertResponseRepository(db), tasks, campaigns, log)
	et := handler.NewEmergingThreatHandler(alerts, h.cenforcer, log)
	et.SetResponse(resp)
	registerEmergingThreatRoutes(h.crouter, et, Middleware(h.dsAuth), nil, passthrough)

	ten := h.tenant.String()
	// Two owner teams: one on each asset, so a start makes a campaign.
	fa, fb := h.finding(h.assetA), h.finding(h.assetB)
	for asset, name := range map[shared.ID]string{h.assetA: "Team A", h.assetB: "Team B"} {
		g := shared.NewID()
		h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, $3, $4)`, g.String(), ten, name, "etr-"+g.String())
		h.exec(`INSERT INTO asset_owners (asset_id, group_id, ownership_type) VALUES ($1, $2, 'primary')`, asset.String(), g.String())
	}
	alertID := shared.NewID()
	h.exec(`INSERT INTO threat_alerts (id, tenant_id, vuln_id, level, tier, ets, state) VALUES ($1, $2, 'CVE-2026-7777', 'immediate', 'confirmed', 80, 'new')`,
		alertID.String(), ten)
	for asset, f := range map[shared.ID]shared.ID{h.assetA: fa, h.assetB: fb} {
		h.exec(`INSERT INTO threat_alert_assets (tenant_id, alert_id, asset_id, match_kind, finding_id) VALUES ($1, $2, $3, 'confirmed', $4)`,
			ten, alertID.String(), asset.String(), f.String())
	}
	// Another organization's alert.
	otherTenant := shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, otherTenant.String(), "etr-"+otherTenant.String())
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, otherTenant.String())
	})
	otherAsset, otherAlert := shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, 'etr other', 'host', 'public', 'high')`,
		otherAsset.String(), otherTenant.String())
	h.exec(`INSERT INTO threat_alerts (id, tenant_id, vuln_id, level, tier, ets, state) VALUES ($1, $2, 'CVE-2026-7777', 'immediate', 'confirmed', 80, 'new')`,
		otherAlert.String(), otherTenant.String())
	h.exec(`INSERT INTO threat_alert_assets (tenant_id, alert_id, asset_id, match_kind) VALUES ($1, $2, $3, 'confirmed')`,
		otherTenant.String(), otherAlert.String(), otherAsset.String())

	path := "/api/v1/emerging-threats/" + alertID.String() + "/response"

	// Without findings:remediation:write: refused on both routes.
	full := h.perms
	h.perms = withoutPerm(full, permission.RemediationWrite.String())
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		if code, _ := h.call(h.owner, false, m, path, nil); code != http.StatusForbidden {
			t.Fatalf("%s without remediation write = %d, want 403", m, code)
		}
	}
	h.perms = full

	// Another organization's alert: 404, nothing created.
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		if code, _ := h.call(h.owner, true, m, "/api/v1/emerging-threats/"+otherAlert.String()+"/response", nil); code != http.StatusNotFound {
			t.Fatalf("%s other tenant's alert = %d, want 404", m, code)
		}
	}

	// The preview: a campaign with one task per team.
	code, plan := h.call(h.owner, true, http.MethodGet, path, nil)
	if code != http.StatusOK || plan["mode"] != "campaign" {
		t.Fatalf("preview = %d %v", code, plan)
	}
	if n := len(plan["tasks"].([]any)); n != 2 {
		t.Fatalf("preview tasks = %d, want 2: %v", n, plan)
	}

	// The start, then a second start shows the same campaign.
	code, res := h.call(h.owner, true, http.MethodPost, path, map[string]any{})
	if code != http.StatusCreated || res["campaign_id"] == nil || len(res["tasks"].([]any)) != 2 {
		t.Fatalf("start = %d %v", code, res)
	}
	code, again := h.call(h.owner, true, http.MethodPost, path, map[string]any{})
	if code != http.StatusOK || again["already_existed"] != true {
		t.Fatalf("second start = %d %v", code, again)
	}
	var campaignsN, tasksN, actionsN int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM remediation_campaigns WHERE tenant_id = $1 AND name = 'CVE-2026-7777 response'`, ten).Scan(&campaignsN); err != nil {
		t.Fatal(err)
	}
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*), count(DISTINCT action_id) FROM remediation_tasks WHERE tenant_id = $1 AND campaign_id = $2`,
		ten, res["campaign_id"]).Scan(&tasksN, &actionsN); err != nil {
		t.Fatal(err)
	}
	if campaignsN != 1 || tasksN != 2 || actionsN != 1 {
		t.Fatalf("campaigns=%d tasks=%d actions=%d, want 1, 2 and 1 shared action", campaignsN, tasksN, actionsN)
	}

	// A later finding is free to join while the alert is open, never once
	// the alert is closed (a closed alert keeps its hosts).
	later := h.finding(h.assetA)
	h.exec(`UPDATE threat_alert_assets SET finding_id = $3 WHERE tenant_id = $1 AND alert_id = $2 AND asset_id = $4`,
		ten, alertID.String(), later.String(), h.assetA.String())
	store := postgres.NewThreatAlertResponseRepository(db)
	for state, want := range map[string]int{"new": 1, "remediating": 1, "resolved": 0, "not_affected": 0} {
		h.exec(`UPDATE threat_alerts SET state = $3 WHERE tenant_id = $1 AND id = $2`, ten, alertID.String(), state)
		ids, err := store.UnclaimedAlertFindings(context.Background(), h.tenant, alertID, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(ids) != want {
			t.Fatalf("unclaimed findings of a %s alert = %d, want %d", state, len(ids), want)
		}
	}
}

func TestEmergingThreatResponse_OutOfScopeAlertIs404_DB(t *testing.T) {
	h := newCampaignTasksHarness(t)
	db := &postgres.DB{DB: h.db}
	log := logger.NewNop()
	alerts := threatalertapp.NewService(postgres.NewThreatAlertRepository(db), nil, log)
	et := handler.NewEmergingThreatHandler(alerts, h.cenforcer, log)
	et.SetResponse(threatresponse.NewService(alerts, postgres.NewThreatAlertResponseRepository(db), h.taskService, h.campaignService, log))
	registerEmergingThreatRoutes(h.crouter, et, Middleware(h.dsAuth), nil, passthrough)

	// An alert on asset B only: outside memberA's scope.
	alertID := shared.NewID()
	h.exec(`INSERT INTO threat_alerts (id, tenant_id, vuln_id, level, tier, ets, state) VALUES ($1, $2, 'CVE-2026-7778', 'immediate', 'confirmed', 80, 'new')`,
		alertID.String(), h.tenant.String())
	h.exec(`INSERT INTO threat_alert_assets (tenant_id, alert_id, asset_id, match_kind, finding_id) VALUES ($1, $2, $3, 'confirmed', $4)`,
		h.tenant.String(), alertID.String(), h.assetB.String(), h.finding(h.assetB).String())
	path := "/api/v1/emerging-threats/" + alertID.String() + "/response"
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		if code, _ := h.call(h.memberA, false, m, path, nil); code != http.StatusNotFound {
			t.Fatalf("%s out of scope = %d, want 404", m, code)
		}
	}
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM threat_alert_responses WHERE tenant_id = $1`, h.tenant.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("responses = %d, want none", n)
	}
}

func withoutPerm(perms []string, drop string) []string {
	out := make([]string, 0, len(perms))
	for _, p := range perms {
		if p != drop {
			out = append(out, p)
		}
	}
	return out
}
