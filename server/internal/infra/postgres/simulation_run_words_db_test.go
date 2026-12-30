package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/compliance"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/simulation"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Each kind of simulation runs to its end and is kept: nothing sent is
// "expected", and each outcome of a check that was sent is stored too.
func TestSimulationRuns_AreKept_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	conn, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ctx, db := t.Context(), &DB{DB: conn}
	tenant := seedTestTenant(context.Background(), t, conn)
	sims, runs := NewSimulationRepository(db), NewSimulationRunRepository(db)
	create := func(kind simulation.SimulationType, targets []string) *simulation.Simulation {
		t.Helper()
		sim, err := simulation.NewSimulation(tenant, "s-"+shared.NewID().String(), kind)
		if err == nil {
			err = sim.SetConfig(map[string]any{"detection_source": "Example SIEM"}, targets, nil)
		}
		if err == nil {
			err = sim.Activate()
		}
		if err == nil {
			err = sims.Create(ctx, sim)
		}
		if err != nil {
			t.Fatal(err)
		}
		return sim
	}
	last := func(sim *simulation.Simulation) (*simulation.Simulation, *simulation.SimulationRun) {
		t.Helper()
		tid, sid := tenant, sim.ID()
		res, err := runs.List(ctx, simulation.RunFilter{TenantID: &tid, SimulationID: &sid}, pagination.New(1, 10))
		if err != nil || len(res.Data) == 0 {
			t.Fatalf("runs %+v (%v)", res, err)
		}
		again, err := sims.GetByID(ctx, tenant, sid)
		if err != nil {
			t.Fatal(err)
		}
		return again, res.Data[0]
	}

	svc := compliance.NewSimulationService(sims, NewControlTestRepository(db), logger.NewNop())
	svc.SetRunRepo(runs)
	for _, kind := range []simulation.SimulationType{simulation.SimulationTypeAtomic, simulation.SimulationTypeCampaign, simulation.SimulationTypeControlTest} {
		sim := create(kind, nil)
		if _, err := svc.RunSimulation(ctx, tenant.String(), sim.ID().String(), ""); err != nil {
			t.Errorf("%s: %v", kind, err)
			continue
		}
		again, run := last(sim)
		if run.Result() != simulation.RunResultExpected || again.LastResult() != "expected" || again.DetectionRate() != 0 {
			t.Errorf("%s: run says %q, simulation %q with rate %v", kind, run.Result(), again.LastResult(), again.DetectionRate())
		}
		if s, _ := run.Output()[simulation.OutputDetectionDetail].(string); s == "" {
			t.Errorf("%s: the run does not say what is expected", kind)
		}
	}

	// A check that was sent: after an expected run, the rate is the mean of
	// the checks only.
	sim := create(simulation.SimulationTypeAtomic, nil)
	if _, err := svc.RunSimulation(ctx, tenant.String(), sim.ID().String(), ""); err != nil {
		t.Fatal(err)
	}
	for outcome, want := range map[string]simulation.RunResult{
		"not_detected": simulation.RunResultPrevented, "detected": simulation.RunResultBypassed,
		"inconclusive": simulation.RunResultPartial, "error": simulation.RunResultError,
	} {
		run := simulation.NewSimulationRun(tenant, sim.ID())
		run.Start()
		if err := runs.Create(ctx, run); err != nil {
			t.Fatal(err)
		}
		if err := svc.FinalizeRun(ctx, tenant, run.ID(), outcome, "s"); err != nil {
			t.Errorf("%s: %v", outcome, err)
			continue
		}
		if again, err := runs.GetByID(ctx, tenant, run.ID()); err != nil || again.Result() != want {
			t.Errorf("%s: kept as %+v (%v)", outcome, again, err)
		}
	}
	if again, _ := last(sim); again.TotalRuns() != 5 || again.PreventionRate() != 0.25 {
		t.Errorf("%d runs, prevention rate %v; want 5 and 0.25 (1 of 4 checks)", again.TotalRuns(), again.PreventionRate())
	}
}
