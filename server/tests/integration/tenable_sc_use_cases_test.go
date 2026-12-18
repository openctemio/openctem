package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/tenablesc"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The connector's own output for two syncs of one Tenable.sc estate
// (testdata/tenablesc/connector_usecase_reports.json, copied from
// openctemio/connector-tenable internal/tenablesc/testdata/tenablesc/
// usecase_reports.json, where the connector produces it against its
// Tenable.sc mock): a full sync with ten open results, then an incremental
// sync in which Tenable.sc marked 150101 on web01 mitigated (CTIS 2.0:
// status resolved and source_lifecycle.last_fixed_at, no properties). The
// organization's closing mode decides what that mitigation does: auto
// closes the finding, review proposes it in Ready to close, off keeps it.
// Another organization's identical finding is never touched, and a result
// the incremental window did not re-read stays open.

type fixedClosing tenant.ClosingMode

func (m fixedClosing) GetClosureSettings(context.Context, string) (*tenant.ClosureSettings, error) {
	return &tenant.ClosureSettings{Mode: tenant.ClosingMode(m)}, nil
}

func loadConnectorUseCases(t *testing.T) map[string][]*ctis.Report {
	t.Helper()
	raw, err := os.ReadFile("testdata/tenablesc/connector_usecase_reports.json")
	if err != nil {
		t.Fatal(err)
	}
	var syncs map[string][]*ctis.Report
	if err := json.Unmarshal(raw, &syncs); err != nil {
		t.Fatalf("use-case reports: %v", err)
	}
	if len(syncs["full"]) == 0 || len(syncs["incremental"]) == 0 {
		t.Fatal("use-case reports lack a sync")
	}
	return syncs
}

// tscOrg is one organization with a connector integration and its sensor.
type tscOrg struct {
	tenant shared.ID
	sensor *sensor.Sensor
	intg   *integration.Integration
}

func newTSCOrg(t *testing.T, sqldb *sql.DB, intRepo *postgres.IntegrationRepository) tscOrg {
	t.Helper()
	tid := seedTenant(t, sqldb)
	sid := seedReportingSensor(t, sqldb, tid, tenablesc.ToolName)
	intg := integration.NewIntegration(shared.NewID(), tid, "Tenable.sc", integration.CategorySecurity,
		integration.ProviderTenable, integration.AuthTypeAPIKey)
	intg.SetConfig(map[string]any{"engine": "tenable_sc", "execution_mode": "sensor", "sensor_id": sid.String(), "instance": "sc-test"})
	if err := intRepo.Create(context.Background(), intg); err != nil {
		t.Fatalf("create integration: %v", err)
	}
	return tscOrg{tenant: tid, intg: intg,
		sensor: &sensor.Sensor{ID: sid, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}}
}

func TestTenableSCConnector_UseCases(t *testing.T) {
	sqldb := setupTestDB(t)
	t.Cleanup(func() { _ = sqldb.Close() })
	db := &postgres.DB{DB: sqldb}
	ctx := context.Background()

	for _, mode := range []tenant.ClosingMode{tenant.ClosingModeAuto, tenant.ClosingModeReview, tenant.ClosingModeOff} {
		t.Run(string(mode), func(t *testing.T) {
			syncs := loadConnectorUseCases(t)
			intRepo := postgres.NewIntegrationRepository(db)
			sensorRepo := postgres.NewSensorRepository(db)
			cmdRepo := postgres.NewCommandRepository(db)
			svc := tenablesc.NewService(intRepo, sensorRepo, cmdRepo, postgres.NewFindingRepository(db), nil, logger.NewNop())
			ing := ingest.NewService(
				postgres.NewAssetRepository(db), postgres.NewFindingRepository(db),
				postgres.NewVulnerabilityRepository(db), postgres.NewComponentRepository(db),
				sensorRepo, postgres.NewBranchRepository(db), postgres.NewTenantRepository(db),
				postgres.NewAuditRepository(db), logger.NewNop())
			ing.SetSourceResolveMode(ingest.SourceResolveEnforce)
			ing.SetClosureSettings(fixedClosing(mode))

			count := func(q string, args ...any) int {
				t.Helper()
				var n int
				if err := sqldb.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
					t.Fatalf("%v: %s", err, q)
				}
				return n
			}
			// syncOnce queues a sync for org, lets its sensor claim it and
			// ingests reports bound to that command.
			syncOnce := func(org tscOrg, reports []*ctis.Report) (shared.ID, []*ingest.Output) {
				t.Helper()
				res, err := svc.RequestSync(ctx, org.tenant, org.intg.ID(), tenablesc.TriggerManual, nil)
				if err != nil {
					t.Fatalf("request sync: %v", err)
				}
				if ok, err := cmdRepo.ClaimForSensor(ctx, org.tenant, res.CommandID, org.sensor.ID.String()); err != nil || !ok {
					t.Fatalf("claim: %v %v", ok, err)
				}
				cmdID := res.CommandID
				bind := ingest.Binding{Kind: ingest.BindingCommand, CommandID: &cmdID, Tool: tenablesc.ToolName,
					CommandType: command.CommandTypeConnectorSync}
				var outs []*ingest.Output
				for _, rep := range reports {
					rep.Metadata.ID = ctis.NewReportID()
					out, err := ing.Ingest(ctx, org.sensor, ingest.Input{Report: rep, Options: ingest.Options{Binding: bind}})
					if err != nil || len(out.Errors) > 0 {
						t.Fatalf("ingest: %v %v", err, out.Errors)
					}
					outs = append(outs, out)
				}
				// The command completes; the integration reconciles and is
				// free for the next sync.
				result, _ := json.Marshal(map[string]any{"status": "completed", "metadata": map[string]any{"tenable_version": "6.4.0"}})
				if _, err := sqldb.ExecContext(ctx, `UPDATE commands SET status = 'completed', started_at = NOW() - interval '1 minute',
					completed_at = NOW(), result = $3 WHERE tenant_id = $1 AND id = $2`, org.tenant.String(), cmdID.String(), result); err != nil {
					t.Fatal(err)
				}
				stored, err := intRepo.GetByTenantAndID(ctx, org.tenant, org.intg.ID())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := svc.Reconcile(ctx, stored); err != nil {
					t.Fatalf("reconcile: %v", err)
				}
				return cmdID, outs
			}

			org, other := newTSCOrg(t, sqldb, intRepo), newTSCOrg(t, sqldb, intRepo)
			syncOnce(org, syncs["full"])
			syncOnce(other, loadConnectorUseCases(t)["full"])
			open := `SELECT COUNT(*) FROM findings WHERE tenant_id = $1 AND tool_name = 'tenable_sc' AND status NOT IN ('resolved')`
			for _, o := range []tscOrg{org, other} {
				if n := count(open, o.tenant.String()); n != 10 {
					t.Fatalf("open findings after the full sync: %d, want 10", n)
				}
			}
			if n := count(`SELECT COUNT(*) FROM assets WHERE tenant_id = $1 AND name IN ('web01.example.com', 'db01.example.com')`,
				org.tenant.String()); n != 2 {
				t.Fatalf("named hosts %d, want web01 and db01", n)
			}

			// Tenable.sc marks 150101 mitigated after the open sighting; the
			// connector reports it in the incremental sync.
			inc := syncs["incremental"]
			mitigatedAt := time.Now().Add(2 * time.Second).UTC()
			for _, r := range inc {
				for i := range r.Findings {
					if r.Findings[i].Status == ctis.FindingStatusResolved {
						r.Findings[i].SourceLifecycle.LastFixedAt = &mitigatedAt
					}
				}
			}
			cmdID, outs := syncOnce(org, inc)
			var mitigated, resolved, proposed int
			for _, o := range outs {
				mitigated += o.FindingsSourceMitigated
				resolved += o.FindingsSourceResolved
				proposed += o.FindingsSourceProposed
			}
			if mitigated != 1 {
				t.Fatalf("mitigated rows recognized: %d, want 1 (the connector's CTIS 2.0 mitigated row)", mitigated)
			}
			fixed := `SELECT COUNT(*) FROM findings WHERE tenant_id = $1 AND rule_id = '150101' AND status = 'resolved'
				AND closure_reason = 'fixed' AND verification = 'source_reported'`
			pending := `SELECT COUNT(*) FROM finding_closure_proposals p JOIN findings f ON f.tenant_id = p.tenant_id AND f.id = p.finding_id
				WHERE p.tenant_id = $1 AND f.rule_id = '150101' AND p.method = 'source_reported' AND p.state = 'pending'`
			switch mode {
			case tenant.ClosingModeAuto:
				if resolved != 1 || count(fixed, org.tenant.String()) != 1 {
					t.Fatalf("auto: resolved %d, want the mitigated finding closed as fixed", resolved)
				}
				if n := count(`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'ingest.source_resolved'
					AND resource_id = $2`, org.tenant.String(), cmdID.String()); n != 1 {
					t.Fatalf("source-resolve audit entries %d, want 1", n)
				}
			case tenant.ClosingModeReview:
				if resolved != 0 || proposed != 1 || count(pending, org.tenant.String()) != 1 || count(fixed, org.tenant.String()) != 0 {
					t.Fatalf("review: resolved %d proposed %d, want one Ready to close proposal and nothing closed", resolved, proposed)
				}
			case tenant.ClosingModeOff:
				if resolved != 0 || proposed != 0 || count(fixed, org.tenant.String()) != 0 {
					t.Fatalf("off: resolved %d proposed %d, want nothing", resolved, proposed)
				}
			}
			// A mitigated row never creates a finding, the old result the
			// window did not re-read stays open, and the other organization's
			// identical finding is untouched.
			if n := count(`SELECT COUNT(*) FROM findings WHERE tenant_id = $1 AND rule_id = '150101'`, org.tenant.String()); n != 1 {
				t.Fatalf("150101 findings %d, want 1", n)
			}
			if n := count(`SELECT COUNT(*) FROM findings WHERE tenant_id = $1 AND rule_id = '150102' AND status <> 'resolved'`,
				org.tenant.String()); n != 1 {
				t.Fatal("a result outside the incremental window was closed")
			}
			if n := count(open, other.tenant.String()); n != 10 || count(pending, other.tenant.String()) != 0 {
				t.Fatalf("another organization's findings changed: %d open", n)
			}
		})
	}
}
