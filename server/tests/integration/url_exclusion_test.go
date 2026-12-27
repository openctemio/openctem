package integration

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scanrun"
	scopesvc "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A workflow run sends no target a URL exclusion covers.
func TestWorkflowRun_URLExclusions(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	pg := &postgres.DB{DB: db}
	workflow := shared.NewID()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO scan_workflows (id, tenant_id, name, description, is_active) VALUES ($1, $2, 'url exclusions', '', TRUE)`, []any{workflow.String(), tenant.String()}},
		{`INSERT INTO scan_workflow_steps (id, scan_workflow_id, step_key, name, description, step_order, tool) VALUES ($1, $2, 'scan', 'Scan', '', 1, 'nuclei')`, []any{shared.NewID().String(), workflow.String()}},
	} {
		if _, err := db.ExecContext(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	seedApprovedExclusion(t, db, tenant, "url", "https://app.example.com/admin/*")
	seedApprovedExclusion(t, db, tenant, "url", "*://old.example.com/*")
	seedScopeTarget(t, db, tenant, "domain", "*.example.com")
	gate := newTriggerServiceWith(db, scansvc.WithScopeExclusionFilter(scopeService(db)),
		scansvc.WithActScope(actScopeChecker(db)), scansvc.WithAttributionGate(ownershipGate(db)))
	cmds := postgres.NewCommandRepository(pg)
	cmds.SetCreateGuard(scopesvc.NewWebJobGuard(scopeService(db), nil))
	svc := scanrun.NewService(
		postgres.NewScanWorkflowRepository(pg), postgres.NewScanWorkflowStepRepository(pg),
		postgres.NewScanRunRepository(pg), postgres.NewStepRunRepository(pg),
		postgres.NewSensorRepository(pg), cmds,
		nil, logger.New(logger.Config{Level: "error"}), scanrun.WithTargetGate(gate))
	const kept = "https://app.example.com/login"
	if _, err := svc.TriggerPipeline(asCaller(ctx, datascope.Caller{UserID: shared.NewID().String(), IsAdmin: true}), scanrun.TriggerRunInput{
		TenantID: tenant.String(), TemplateID: workflow.String(), TriggerType: "api", Context: map[string]any{"targets": []any{
			"https://app.example.com:443/admin/x", "https://user@app.example.com/admin/x", "https://app.example.com/a/../admin/x", "https://old.example.com/", kept,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := db.QueryRowContext(ctx, `SELECT payload FROM commands WHERE tenant_id = $1`, tenant.String()).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if got := payloadTargets(p); !slices.Equal(got, []string{kept}) {
		t.Fatalf("sent %q, want only %s", got, kept)
	}
}

// A discovered URL a URL exclusion covers does not enter the inventory.
func TestIngest_URLExclusions(t *testing.T) {
	r := newV2Rig(t, ingest.DefaultBlindingGuard())
	tn := r.newTenant("httpx")
	ctx := context.Background()
	db := &postgres.DB{DB: r.db}
	svc := ingest.NewService(
		postgres.NewAssetRepository(db), postgres.NewFindingRepository(db),
		postgres.NewVulnerabilityRepository(db), postgres.NewComponentRepository(db),
		postgres.NewSensorRepository(db), postgres.NewBranchRepository(db), postgres.NewTenantRepository(db),
		postgres.NewAuditRepository(db), logger.NewNop())
	svc.SetExclusionSource(scopeService(r.db))
	seedApprovedExclusion(t, r.db, tn.tenant, "url", "https://app.example.com/admin/*")
	seedApprovedExclusion(t, r.db, tn.tenant, "url", "https://app.example.com/report/")
	seedApprovedExclusion(t, r.db, tn.tenant, "url", "*://old.example.com/*")
	tid := tn.tenant
	var assets []ctis.Asset
	for i, u := range []string{
		"https://app.example.com:443/admin/x", "https://app.example.com/a/../admin/y", "https://app.example.com//admin/z", "https://app.example.com/report", "https://app.example.com/report/2026",
		"https://old.example.com/", "https://app.example.com/login",
	} {
		assets = append(assets, ctis.Asset{ID: string(rune('a' + i)), Type: ctis.AssetTypeWebApplication, Value: u})
	}
	out, err := svc.Ingest(ctx, &sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive},
		ingest.Input{Report: &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "httpx"}, Assets: assets,
			Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC()}}})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := r.db.QueryContext(ctx, `SELECT name FROM assets WHERE tenant_id = $1 AND name LIKE 'http%' ORDER BY name`, tid.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if want := []string{"https://app.example.com/login"}; rows.Err() != nil || !slices.Equal(names, want) || out.AssetsSkippedExcluded != 6 {
		t.Fatalf("added %q and skipped %d, want %q and 6 (%v)", names, out.AssetsSkippedExcluded, want, rows.Err())
	}
}
