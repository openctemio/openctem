package integration

// Only a person or an inventory source lowers an asset's exposure, through
// the real ingest on a migrated database.

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func reachable(a ctis.Asset, v bool) ctis.Asset {
	a.IsInternetAccessible = ctis.Bool(v)
	return a
}

// seedExposure creates the asset through a scan and sets the exposure it
// shows, with no source recorded for it.
func (g *reconcileRig) seedExposure(name, exposure string) {
	g.t.Helper()
	g.report("", time.Now().Add(-10*time.Hour), reconHost(name))
	if _, err := g.r.db.ExecContext(context.Background(), `UPDATE assets SET exposure = $3 WHERE tenant_id = $1 AND name = $2`,
		g.tn.tenant.String(), name, exposure); err != nil {
		g.t.Fatal(err)
	}
}

func (g *reconcileRig) wantExposure(name, want, why string) {
	g.t.Helper()
	if _, _, got, _ := g.attrs(name); got != want {
		g.t.Errorf("%s: exposure %s, want %s", why, got, want)
	}
}

func (g *reconcileRig) statuses(name string) map[string]asset.CandidateStatus {
	g.t.Helper()
	views, err := g.assets.GetAttributeSources(context.Background(), g.tn.tenant.String(), g.assetID(name))
	if err != nil {
		g.t.Fatal(err)
	}
	out := map[string]asset.CandidateStatus{}
	for _, v := range views {
		if v.Attribute != asset.AttrExposure {
			continue
		}
		if v.Conflict {
			g.t.Errorf("%s: a claim that cannot lower is shown as a conflict", name)
		}
		for _, c := range v.Candidates {
			out[string(c.Kind)+":"+c.Value] = c.Status
		}
	}
	return out
}

func TestExposureFloor_ScanUploadAndFeedCannotLower(t *testing.T) {
	g := newReconcileRig(t)
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, shown string
		kind        asset.SourceKind // "" is a scan bound to a job on the asset
	}{
		{"scan-public.example.com", "public", ""},
		{"scan-unknown.example.com", "unknown", ""},
		{"scan-restricted.example.com", "restricted", ""},
		{"import.example.com", "public", asset.SourceKindImport},
		{"feed.example.com", "public", asset.SourceKindFeed},
	} {
		g.seedExposure(tc.name, tc.shown)
		g.report(tc.kind, now.Add(-time.Hour), reachable(reconHost(tc.name), false))
		g.wantExposure(tc.name, tc.shown, tc.name)
		kind := tc.kind
		if kind == "" {
			kind = asset.SourceKindScan
		}
		if got := g.statuses(tc.name)[string(kind)+":private"]; got != "cannot_lower" {
			t.Errorf("%s: the claim is listed as %q, want cannot_lower", tc.name, got)
		}
	}

	// The tool that reached it says later that it did not: its evidence stays.
	const own = "own-evidence.example.com"
	g.seedExposure(own, "unknown")
	g.report("", now.Add(-3*time.Hour), reachable(reconHost(own), true))
	g.report("", now.Add(-2*time.Hour), reachable(reconHost(own), false))
	g.wantExposure(own, "public", "same tool, later not reachable")
	if got := g.statuses(own)["scan:public"]; got != asset.CandidateWinner {
		t.Errorf("the tool's own evidence is %q, want it kept as the winner", got)
	}
	// Past its time limit the evidence no longer counts; the value stays.
	if _, err := g.r.db.ExecContext(context.Background(), `UPDATE asset_attribute_sources SET observed_at = now() - interval '90 days'
		WHERE tenant_id = $1 AND asset_id = $2`, g.tn.tenant.String(), g.assetID(own)); err != nil {
		t.Fatal(err)
	}
	id, _ := shared.IDFromString(g.assetID(own))
	if _, err := g.assets.ResolveAttributes(context.Background(), g.tn.tenant, []shared.ID{id}, asset.ChangeReasonTTLExpiry); err != nil {
		t.Fatal(err)
	}
	g.wantExposure(own, "public", "evidence expired")

	// One report naming the asset twice: the reachable row counts, whatever the order.
	const twice = "twice.example.com"
	g.seedExposure(twice, "unknown")
	a, b := reachable(reconHost(twice), false), reachable(reconHost(twice), true)
	b.ID = "h2"
	tid := g.tn.tenant
	if _, err := g.r.svc.Ingest(context.Background(), &sensor.Sensor{ID: g.tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive},
		ingest.Input{Report: &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "nmap"}, Assets: []ctis.Asset{a, b},
			Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: now}},
			Options: ingest.Options{Binding: ingest.Binding{Kind: ingest.BindingCommand, Targets: []string{twice}}}}); err != nil {
		t.Fatal(err)
	}
	g.wantExposure(twice, "public", "one report, both claims")
}

func TestExposureFloor_InventoryLowersAndScansRaise(t *testing.T) {
	g := newReconcileRig(t)
	other := newReconcileRig(t)
	now := time.Now().UTC()
	const name = "inv.example.com"
	g.seedExposure(name, "public")
	other.seedExposure(name, "public")
	g.report(asset.SourceKindIntegration, now.Add(-3*time.Hour), reachable(reconHost(name), false))
	g.wantExposure(name, "private", "the inventory lowers")
	other.wantExposure(name, "public", "the same name in another organization")

	// A scan's equal claim does not hold it there when a scan reaches it.
	g.report("", now.Add(-2*time.Hour), reachable(reconHost(name), true))
	g.wantExposure(name, "public", "a scan raises")
	g.report(asset.SourceKindIntegration, now.Add(-time.Hour), reachable(reconHost(name), false))
	g.wantExposure(name, "public", "fresh evidence outranks the inventory")
}

// Releasing a held report is a decision about the report, not about the
// asset: whoever releases it, it does not lower the exposure.
func TestExposureFloor_ReleasedReportCannotLower(t *testing.T) {
	r, tn, svc, results, agt := releaseRig(t, "dnsx")
	ctx := context.Background()
	g := newReconcileRig(t)
	svc.SetAttributeReconciler(g.assets)
	for role, name := range map[string]string{"member": "rel-a.example.org", "owner": "rel-b.example.org"} {
		user := shared.NewID()
		if _, err := r.db.ExecContext(ctx, `INSERT INTO users (id, email, name) VALUES ($1, $2, $3)`, user.String(), user.String()+"@example.org", role); err != nil {
			t.Fatal(err)
		}
		if _, err := r.db.ExecContext(ctx, `INSERT INTO tenant_members (id, tenant_id, user_id, role) VALUES ($1, $2, $3, $4)`,
			shared.NewID().String(), tn.tenant.String(), user.String(), role); err != nil {
			t.Fatal(err)
		}
		if _, err := r.db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status, exposure) VALUES ($1, $2, $3, 'host', 'medium', 'active', 'public')`,
			shared.NewID().String(), tn.tenant.String(), name); err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "dnsx"},
			Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC(), Channel: ctis.ChannelScanner},
			Assets:   []ctis.Asset{reachable(reconHost(name), false)}})
		if err != nil {
			t.Fatal(err)
		}
		item := &sensorresult.Item{TenantID: tn.tenant, SensorID: agt.ID, SensorType: "worker", Protocol: sensorresult.ProtocolV1,
			Route: "ctis", ReportID: shared.NewID().String(), ToolName: "dnsx", Reason: sensorresult.ReasonNoCommand, Payload: payload, AssetsCount: 1}
		if err := results.Create(ctx, item, sensorresult.DefaultLimits()); err != nil {
			t.Fatal(err)
		}
		out, err := svc.AcceptQuarantined(ctx, auditapp.AuditContext{}, tn.tenant, item.ID, user)
		if err != nil {
			t.Fatal(err)
		}
		var exposure string
		var claims int
		if err := r.db.QueryRowContext(ctx, `SELECT a.exposure, (SELECT count(*) FROM asset_attribute_sources s WHERE s.asset_id = a.id AND s.attribute = 'exposure' AND s.value = 'private')
			FROM assets a WHERE a.tenant_id = $1 AND a.name = $2`, tn.tenant.String(), name).Scan(&exposure, &claims); err != nil {
			t.Fatal(err)
		}
		if exposure != "public" || claims != 1 {
			t.Errorf("released by a %s: exposure %s with %d recorded claims (%d assets updated), want public and 1", role, exposure, claims, out.AssetsUpdated)
		}
	}
}

// A new DNS name a plain scan calls not reachable starts as unknown; only an
// inventory source starts it as private (ingest_private_zone_test.go).
func TestExposureFloor_NewDNSNameFromAScan(t *testing.T) {
	g := newReconcileRig(t)
	const name = "db.scan-only.example"
	dns := ctis.Asset{ID: "d", Type: ctis.AssetTypeDomainName, Value: name}
	g.report("", time.Now().Add(-2*time.Hour), reachable(dns, false))
	g.wantExposure(name, "unknown", "first report")
	g.report("", time.Now().Add(-time.Hour), reachable(dns, false))
	g.wantExposure(name, "unknown", "the same claim again")
	g.report("", time.Now(), reachable(dns, true))
	g.wantExposure(name, "public", "a scan reached it")
}
