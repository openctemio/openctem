package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type populationFixture struct {
	t      *testing.T
	ctx    context.Context
	db     *sql.DB
	tenant string
	h      *CTEMCycleHandler
}

func newPopulationFixture(t *testing.T) *populationFixture {
	t.Helper()
	raw, ctx := openHandlerTestDB(t)
	db := &postgres.DB{DB: raw}
	return &populationFixture{
		t: t, ctx: ctx, db: raw, tenant: seedHandlerTenant(ctx, t, raw),
		h: NewCTEMCycleHandler(postgres.NewCTEMCycleRepository(db), postgres.NewCTEMCycleMetricsRepository(db),
			logger.NewNop()).WithDataScope(unrestrictedDataScope()),
	}
}

func (f *populationFixture) scan(query string, args []any, dest ...any) {
	f.t.Helper()
	if err := f.db.QueryRowContext(f.ctx, query, args...).Scan(dest...); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
}

func (f *populationFixture) id(query string, args ...any) string {
	f.t.Helper()
	var id string
	f.scan(query, args, &id)
	return id
}

func (f *populationFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, query, args...); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
}

func (f *populationFixture) asset(tenant, name, status string) string {
	return f.id(`INSERT INTO assets (tenant_id, name, asset_type, status) VALUES ($1,$2,'host',$3) RETURNING id`,
		tenant, name, status)
}

func (f *populationFixture) service(tenant, name string, assets ...string) string {
	id := f.id(`INSERT INTO business_services (tenant_id, name) VALUES ($1,$2) RETURNING id`, tenant, name)
	for _, a := range assets {
		f.exec(`INSERT INTO business_service_assets (tenant_id, service_id, asset_id) VALUES ($1,$2,$3)`, tenant, id, a)
	}
	return id
}

func (f *populationFixture) cycle(status, charter string) string {
	activated := any(nil)
	if status != "planning" {
		activated = time.Now().Add(-48 * time.Hour)
	}
	closed := any(nil)
	if status == "closed" {
		closed = time.Now()
	}
	return f.id(`INSERT INTO ctem_cycles (tenant_id, name, status, created_by, activated_at, closed_at, charter)
		VALUES ($1,'population',$2,$3,$4,$5,$6::jsonb) RETURNING id`,
		f.tenant, status, shared.NewID().String(), activated, closed, charter)
}

func (f *populationFixture) call(h http.HandlerFunc, method, cycleID string) (int, map[string]any) {
	f.t.Helper()
	w := httptest.NewRecorder()
	h(w, cycleRequest(method, "/api/v1/ctem-cycles/"+cycleID, f.tenant, cycleID))
	body := map[string]any{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		f.t.Fatalf("decode: %v (%s)", err, w.Body.String())
	}
	return w.Code, body
}

// A cycle limited to services that give it no asset is refused: it stays in
// planning with nothing written. Archived, deleted and another tenant's assets
// give it none.
func TestCTEMCycleHandler_ActivateRefusesAScopeWithNoAssets(t *testing.T) {
	f := newPopulationFixture(t)
	f.asset(f.tenant, "elsewhere.example.com", "active")
	archived := f.asset(f.tenant, "old.example.com", "archived")
	deleted := f.asset(f.tenant, "gone.example.com", "active")
	f.exec(`UPDATE assets SET deleted_at = NOW() WHERE id = $1`, deleted)
	other := seedHandlerTenant(f.ctx, t, f.db)
	foreign := f.service(other, "Foreign", f.asset(other, "foreign.example.com", "active"))

	for name, service := range map[string]string{
		"no linked assets": f.service(f.tenant, "Empty"),
		"only retired":     f.service(f.tenant, "Retired", archived, deleted),
		"another tenant's": foreign,
	} {
		cycle := f.cycle("planning", `{"in_scope_services":["`+service+`"]}`)
		code, body := f.call(f.h.Activate, http.MethodPost, cycle)
		if code != http.StatusConflict || body["code"] != "CYCLE_NO_ASSETS" {
			t.Fatalf("%s: status %d body %v, want 409 CYCLE_NO_ASSETS", name, code, body)
		}
		var status string
		var activated sql.NullTime
		var rows int
		f.scan(`SELECT status, activated_at,
			(SELECT COUNT(*) FROM ctem_cycle_scope_snapshots WHERE cycle_id = $1)
			FROM ctem_cycles WHERE id = $1`, []any{cycle}, &status, &activated, &rows)
		if status != "planning" || activated.Valid || rows != 0 {
			t.Fatalf("%s: status=%s activated=%v rows=%d, want nothing written", name, status, activated.Valid, rows)
		}
	}
}

// Each asset is taken once, and archived or deleted assets are left out.
func TestCTEMCycleHandler_ActivateCountsEachLiveAssetOnce(t *testing.T) {
	f := newPopulationFixture(t)
	shared1 := f.asset(f.tenant, "shared.example.com", "active")
	archived := f.asset(f.tenant, "old.example.com", "archived")
	deleted := f.asset(f.tenant, "gone.example.com", "active")
	f.exec(`UPDATE assets SET deleted_at = NOW() WHERE id = $1`, deleted)
	a := f.service(f.tenant, "A", shared1, archived, deleted)
	b := f.service(f.tenant, "B", shared1)

	for name, charter := range map[string]string{
		"services":     `{"in_scope_services":["` + a + `","` + b + `"]}`,
		"organization": `{}`,
	} {
		cycle := f.cycle("planning", charter)
		code, body := f.call(f.h.Activate, http.MethodPost, cycle)
		if code != http.StatusOK || body["scope_assets"] != float64(1) || body["scope_kind"] != name {
			t.Fatalf("%s: status %d body %v", name, code, body)
		}
		var rows int
		f.scan(`SELECT COUNT(*) FROM ctem_cycle_scope_snapshots WHERE cycle_id = $1`, []any{cycle}, &rows)
		if rows != 1 {
			t.Fatalf("%s: %d snapshot rows, want 1", name, rows)
		}
	}
}

// A cycle activated with an empty snapshot before activation refused it shows
// no organization figure as its own, and what was stored is left in place.
func TestCTEMCycleHandler_EmptySnapshotCycleSaysNoAssets(t *testing.T) {
	f := newPopulationFixture(t)
	f.asset(f.tenant, "org.example.com", "active")
	cycle := f.cycle("closed", `{"success_criteria":[{"name":"fix","metric":"findings resolved","target":">= 1"}]}`)
	f.exec(`UPDATE ctem_cycles SET charter_evaluation = $2::jsonb WHERE id = $1`, cycle,
		`{"met":1,"unmet":0,"completion_rate":100,"measured_on":"organization",
		  "criteria":[{"name":"fix","metric_key":"findings_resolved","outcome":"met","actual":7}]}`)
	f.exec(`INSERT INTO ctem_cycle_metrics (cycle_id, metric_type, value)
		VALUES ($1,'findings_resolved',7), ($1,'charter_completion_rate',100)`, cycle)

	_, body := f.call(f.h.Get, http.MethodGet, cycle)
	ev, _ := body["charter_evaluation"].(map[string]any)
	if body["no_assets"] != true || ev == nil || ev["met"] != float64(0) || ev["not_measurable"] != float64(1) ||
		ev["completion_rate"] != nil || ev["measured_on"] != "no_assets" {
		t.Fatalf("get: %v", body)
	}

	_, body = f.call(f.h.GetMetrics, http.MethodGet, cycle)
	values, _ := body["values"].(map[string]any)
	rows, _ := body["metrics"].([]any)
	if body["no_assets"] != true || len(values) != 1 || values["scope_assets"] != float64(0) || len(rows) != 0 {
		t.Fatalf("metrics: %v", body)
	}
	var stored int
	f.scan(`SELECT COUNT(*) FROM ctem_cycle_metrics WHERE cycle_id = $1`, []any{cycle}, &stored)
	if stored != 2 {
		t.Fatalf("stored metric rows = %d, want the 2 left in place", stored)
	}

	w := httptest.NewRecorder()
	f.h.MetricsTrend(w, cycleRequest(http.MethodGet, "/api/v1/ctem-cycles/metrics/trend", f.tenant, ""))
	var trend map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &trend); err != nil || trend["cycles_analyzed"] != float64(0) {
		t.Fatalf("trend: %s (%v)", w.Body.String(), err)
	}
}

// A cycle limited to services is closed on its own assets: the open backlog is
// counted there, and a risk criterion, which only the organization has, is not
// judged.
func TestCTEMCycleHandler_ServiceCycleFiguresAreItsOwn(t *testing.T) {
	f := newPopulationFixture(t)
	inside := f.asset(f.tenant, "inside.example.com", "active")
	outside := f.asset(f.tenant, "outside.example.com", "active")
	service := f.service(f.tenant, "A", inside)
	cycle := f.cycle("review", `{"in_scope_services":["`+service+`"],"success_criteria":[
		{"name":"one P0 left at most","metric":"P0 open","target":"<= 1"},
		{"name":"cut risk","metric":"risk reduction","target":">= 10%"}]}`)
	f.exec(`INSERT INTO ctem_cycle_scope_snapshots (cycle_id, asset_id) VALUES ($1,$2)`, cycle, inside)
	for i, asset := range []string{inside, outside, outside} {
		f.exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, status,
			fingerprint, created_at, priority_class)
			VALUES ($1,$2,'sast','tool','msg','high','new',$3,NOW() - INTERVAL '1 day','P0')`,
			f.tenant, asset, cycle+string(rune('a'+i)))
	}
	f.exec(`INSERT INTO risk_snapshots (tenant_id, snapshot_date, risk_score_avg, p0_open, p1_open)
		VALUES ($1, CURRENT_DATE - 5, 80, 9, 9), ($1, CURRENT_DATE - 1, 40, 9, 9)`, f.tenant)

	code, body := f.call(f.h.Close, http.MethodPost, cycle)
	ev, _ := body["charter_evaluation"].(map[string]any)
	if code != http.StatusOK || ev == nil || ev["met"] != float64(1) || ev["unmet"] != float64(0) ||
		ev["not_measurable"] != float64(1) {
		t.Fatalf("close: %d %v", code, body)
	}

	_, body = f.call(f.h.GetMetrics, http.MethodGet, cycle)
	values, _ := body["values"].(map[string]any)
	if values["p0_open_at_close"] != float64(1) || values["risk_reduction_pct"] != float64(50) {
		t.Fatalf("values: %v", values)
	}
	wide, _ := json.Marshal(body["organization_wide"])
	if string(wide) != `["risk_after","risk_before","risk_reduction_pct","scope_drift_size"]` {
		t.Fatalf("organization_wide = %s", wide)
	}
}
