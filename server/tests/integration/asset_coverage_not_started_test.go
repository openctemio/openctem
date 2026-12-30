package integration

// A first check that cannot start (RFC-093). A pair never tried before is
// ready on every pass, so whatever a failed start leaves behind would be left
// again a minute later: ten passes must leave what one pass left, and the pair
// says why it waits. The runs start through the real scan service.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	coverageapp "github.com/openctemio/openctem/server/internal/app/coverage"
	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// noSensors: the organization has no sensor online.
type noSensors struct{ availableSensors }

func (noSensors) CheckSensorAvailability(context.Context, shared.ID, string, bool) *scansvc.SensorAvailability {
	return &scansvc.SensorAvailability{Message: "no sensor is online"}
}

// noTool: sensors are online and none has the tool.
type noTool struct{}

func (noTool) ToolAvailabilityFor(_ context.Context, _ shared.ID, _ *shared.ID, tool string) (*sensordom.ToolAvailability, error) {
	return &sensordom.ToolAvailability{Name: tool, Status: sensordom.ToolNoSensor}, nil
}

// unwritableCommands fails every write of a run's tasks, after the run exists.
type unwritableCommands struct{ *postgres.CommandRepository }

func (unwritableCommands) CreateBatch(context.Context, commanddom.Batch) error {
	return errors.New("connection reset by peer")
}

// unwritableScans fails the write before the run exists.
type unwritableScans struct{ *postgres.ScanRepository }

func (unwritableScans) Update(context.Context, *scan.Scan) error {
	return errors.New("connection reset by peer")
}

func TestAssetCoverage_FirstRunThatCannotStartLeavesNoPile(t *testing.T) {
	for _, c := range []struct {
		name      string
		sensors   scansvc.SensorSelector
		tools     scansvc.ToolAvailability
		commands  bool // the run's tasks cannot be written
		scans     bool // the scan cannot be written
		readiness bool // the planner's check before the run is on
		state     string
		outcome   string
		runs      int
	}{
		{name: "no sensor", sensors: noSensors{}, readiness: true, state: "paused:no_eligible_sensor"},
		{name: "the sensor went away after the check", sensors: noSensors{}, state: "paused:no_eligible_sensor"},
		{name: "no sensor has the tool", tools: noTool{}, state: "paused:tool_missing"},
		{name: "an error before the run", scans: true, state: "failed:", outcome: "not_dispatched"},
		{name: "an error after the run was written", commands: true, state: "failed:", outcome: "not_dispatched", runs: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := newCovRig(t)
			ctx := context.Background()
			a := g.r.newTenant()
			g.exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern) VALUES ($1, 'domain', '*.start.test')`, a.tenant)
			id := g.asset(a, "new.start.test", "subdomain", "", "")

			pg := &postgres.DB{DB: g.r.db}
			var scans scan.Repository = postgres.NewScanRepository(pg)
			if c.scans {
				scans = unwritableScans{postgres.NewScanRepository(pg)}
			}
			var commands commanddom.Repository = postgres.NewCommandRepository(pg)
			if c.commands {
				commands = unwritableCommands{postgres.NewCommandRepository(pg)}
			}
			sensors := c.sensors
			if sensors == nil {
				sensors = availableSensors{}
			}
			opts := []scansvc.ServiceOption{scansvc.WithAuditService(app.NewScanAuditServiceAdapter(
				auditapp.NewAuditService(postgres.NewAuditRepository(pg), logger.NewNop())))}
			if c.tools != nil {
				opts = append(opts, scansvc.WithToolAvailability(c.tools))
			}
			svc := scansvc.NewService(scans, postgres.NewScanWorkflowRepository(pg), postgres.NewAssetGroupRepository(pg),
				postgres.NewScanRunRepository(pg), postgres.NewScanWorkflowStepRepository(pg), postgres.NewStepRunRepository(pg),
				commands, nil, postgres.NewToolRepository(pg), sensors, nil, logger.NewNop(), allowAllTargetChecks(opts...)...)
			g.svc.EnablePlanning(g.repo, svc, coverageapp.GovernanceSwitch{Modes: fixedMode{m: scangov.ModeOff}},
				coverageapp.Config{FillBatches: true})
			if c.readiness {
				g.svc.EnableReadiness(svc)
			}
			rec := &recAlerts{admin: shared.NewID()}
			g.svc.EnableAlerts(g.repo, rec, rec, rec)

			left := func() map[string]int {
				t.Helper()
				out := map[string]int{"alerts": len(rec.inApp), "events": len(rec.events)}
				for _, table := range []string{"scan_runs", "commands", "audit_logs", "scans"} {
					var n int
					if err := g.r.db.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` WHERE tenant_id = $1`, a.tenant.String()).Scan(&n); err != nil {
						t.Fatal(err)
					}
					out[table] = n
				}
				return out
			}
			pass := func() {
				t.Helper()
				if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
					t.Fatal(err)
				}
			}
			dnsRuns := func() (n int) {
				t.Helper()
				if err := g.r.db.QueryRowContext(ctx, `SELECT count(*) FROM scan_runs r JOIN scans s ON s.id = r.scan_id
					WHERE r.tenant_id = $1 AND s.managed_key = 'resolve.dns'`, a.tenant.String()).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}

			pass()
			first := left()
			for range 9 {
				pass()
			}
			tenth := left()
			t.Logf("after 1 pass %v, after 10 passes %v", first, tenth)
			if !maps.Equal(first, tenth) {
				t.Errorf("each pass leaves something behind: %v after 1 pass, %v after 10", first, tenth)
			}
			if n := dnsRuns(); n != c.runs || tenth["commands"] != 0 {
				t.Errorf("%d runs and %d commands, want %d and 0", n, tenth["commands"], c.runs)
			}

			row := func() string {
				t.Helper()
				rows, err := g.repo.ListForAsset(ctx, a.tenant, id)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range rows {
					if r.Capability != "resolve.dns" {
						continue
					}
					if r.LastAttemptAt != nil {
						t.Errorf("a start that failed counts as an attempt: %v", r.LastAttemptAt)
					}
					if c.outcome != "" && r.LastError == "" {
						t.Error("the pair does not say why it waits")
					}
					due := time.Duration(0)
					if r.NextDueAt != nil {
						due = time.Until(*r.NextDueAt).Round(time.Hour)
					}
					return fmt.Sprintf("%s:%s %s %s", r.State, r.Reason, r.LastOutcome, due)
				}
				t.Fatal("no resolve.dns pair")
				return ""
			}
			got := row()
			want := fmt.Sprintf("%s %s ", c.state, c.outcome)
			if c.outcome != "" {
				want += time.Hour.String()
			} else {
				got = got[:len(want)]
			}
			if got != want {
				t.Errorf("the pair is %q, want %q", got, want)
			}

			// The next try comes when its time has come, and waits longer.
			if c.outcome != "" {
				g.exec(`UPDATE asset_coverage SET next_due_at = now() - interval '3 hours' WHERE tenant_id = $1 AND capability = 'resolve.dns'`, a.tenant)
				pass()
				if got, want := row(), fmt.Sprintf("%s %s %s", c.state, c.outcome, 2*time.Hour); got != want {
					t.Errorf("after the second failure the pair is %q, want %q", got, want)
				}
				if n := dnsRuns(); n != 2*c.runs {
					t.Errorf("%d runs after the second try, want %d", n, 2*c.runs)
				}
			}
		})
	}
}
