package compliance

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/simulation"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

func TestMapOutcomeToResult(t *testing.T) {
	cases := []struct {
		outcome string
		want    simulation.RunResult
	}{
		{"not_detected", simulation.RunResultPrevented}, // unreachable → control held
		{"detected", simulation.RunResultBypassed},      // reachable → path open
		{"inconclusive", simulation.RunResultPartial},
		{"error", simulation.RunResultError},
		{"garbage", simulation.RunResultError},
	}
	for _, tc := range cases {
		got := mapOutcomeToResult(tc.outcome)
		if got.result != tc.want {
			t.Errorf("mapOutcomeToResult(%q) = %q, want %q", tc.outcome, got.result, tc.want)
		}
		for _, word := range []string{got.detection, got.prevention} {
			if word == "" || len(word) > 20 {
				t.Errorf("%q: %q does not fit its column", tc.outcome, word)
			}
		}
		if got.detectionDetail == "" || got.preventionDetail == "" {
			t.Errorf("%q: no sentence says what the word means", tc.outcome)
		}
	}
}

// --- fakes for FinalizeRun ---

type fakeRunRepo struct {
	simulation.RunRepository
	run       *simulation.SimulationRun
	getErr    error
	updated   *simulation.SimulationRun
	createErr error
}

func (r *fakeRunRepo) GetByID(_ context.Context, _, _ shared.ID) (*simulation.SimulationRun, error) {
	return r.run, r.getErr
}
func (r *fakeRunRepo) List(_ context.Context, f simulation.RunFilter, p pagination.Pagination) (pagination.Result[*simulation.SimulationRun], error) {
	if !f.Sent {
		return pagination.Result[*simulation.SimulationRun]{}, errors.New("asked for every run")
	}
	return pagination.NewResult([]*simulation.SimulationRun{r.run}, 1, p), nil
}
func (r *fakeRunRepo) Create(_ context.Context, run *simulation.SimulationRun) error {
	r.run = run
	return r.createErr
}
func (r *fakeRunRepo) Update(_ context.Context, run *simulation.SimulationRun) error {
	r.updated = run
	return nil
}

type fakeSimRepo struct {
	simulation.SimulationRepository
	sim     *simulation.Simulation
	updated *simulation.Simulation
}

func (r *fakeSimRepo) GetByID(_ context.Context, _, _ shared.ID) (*simulation.Simulation, error) {
	return r.sim, nil
}
func (r *fakeSimRepo) Update(_ context.Context, sim *simulation.Simulation) error {
	r.updated = sim
	return nil
}

func TestFinalizeRun_CompletesRunningRunAndRecordsStats(t *testing.T) {
	tenantID := shared.NewID()
	sim, err := simulation.NewSimulation(tenantID, "sim", simulation.SimulationTypeAtomic)
	if err != nil {
		t.Fatalf("NewSimulation: %v", err)
	}
	run := simulation.NewSimulationRun(tenantID, sim.ID())
	run.Start() // status = running

	runRepo := &fakeRunRepo{run: run}
	simRepo := &fakeSimRepo{sim: sim}
	svc := &SimulationService{simRepo: simRepo, runRepo: runRepo, logger: logger.NewNop()}

	if err := svc.FinalizeRun(context.Background(), tenantID, run.ID(), "not_detected", "port closed"); err != nil {
		t.Fatalf("FinalizeRun: %v", err)
	}

	if runRepo.updated == nil {
		t.Fatal("run was not persisted")
	}
	if runRepo.updated.Status() != simulation.RunStatusCompleted {
		t.Errorf("run status = %q, want completed", runRepo.updated.Status())
	}
	if runRepo.updated.Result() != simulation.RunResultPrevented {
		t.Errorf("run result = %q, want prevented (not_detected)", runRepo.updated.Result())
	}
	if runRepo.updated.Output()["verified"] != true {
		t.Error("live-finalized run must be flagged verified:true")
	}
	if simRepo.updated == nil {
		t.Error("simulation stats were not rolled forward")
	}
}

func TestFinalizeRun_SkipsAlreadyFinalizedRun(t *testing.T) {
	tenantID := shared.NewID()
	run := simulation.NewSimulationRun(tenantID, shared.NewID())
	run.Start()
	run.Complete(simulation.RunResultDetected, "d", "p", map[string]any{}) // already completed

	runRepo := &fakeRunRepo{run: run}
	svc := &SimulationService{runRepo: runRepo, logger: logger.NewNop()}

	if err := svc.FinalizeRun(context.Background(), tenantID, run.ID(), "detected", ""); err != nil {
		t.Fatalf("FinalizeRun: %v", err)
	}
	if runRepo.updated != nil {
		t.Error("an already-completed run must not be updated again (idempotent)")
	}
}

type fakeSafeCheck struct{ refuse error }

func (c fakeSafeCheck) DispatchSimulationCheck(context.Context, shared.ID, shared.ID, shared.ID, string) (shared.ID, error) {
	return shared.NewID(), c.refuse
}
func (c fakeSafeCheck) CanCheckSimulation(context.Context, shared.ID, shared.ID, string) error {
	return c.refuse
}

// What a run will do is known before it is started, and a check that was sent
// is never recorded as a run that sent nothing.
func TestSendsTraffic(t *testing.T) {
	sim := newSim(t, simulation.SimulationTypeAtomic, nil)
	if err := sim.SetConfig(nil, []string{shared.NewID().String()}, nil); err != nil {
		t.Fatal(err)
	}
	runs := &fakeRunRepo{}
	svc := &SimulationService{simRepo: &fakeSimRepo{sim: sim}, runRepo: runs, logger: logger.NewNop()}
	if svc.SendsTraffic(t.Context(), sim) {
		t.Error("sends without anything that can send")
	}
	if err := sim.Activate(); err != nil {
		t.Fatal(err)
	}
	untargeted := newSim(t, simulation.SimulationTypeAtomic, nil)
	if err := untargeted.Activate(); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		sim   *simulation.Simulation
		check fakeSafeCheck
		sends bool
	}{
		"allowed":   {sim, fakeSafeCheck{}, true},
		"refused":   {sim, fakeSafeCheck{refuse: errors.New("no sensor")}, false},
		"no target": {untargeted, fakeSafeCheck{}, false},
	} {
		svc.safeCheck = tc.check
		if got := svc.SendsTraffic(t.Context(), tc.sim); got != tc.sends {
			t.Errorf("%s: says it sends = %v, want %v", name, got, tc.sends)
		}
		run := simulation.NewSimulationRun(tc.sim.TenantID(), tc.sim.ID())
		run.Start()
		if sent, err := svc.tryDispatchLive(t.Context(), tc.sim.TenantID(), tc.sim, run); err != nil || sent != tc.sends {
			t.Errorf("%s: the run sent = %v (%v), want %v", name, sent, err, tc.sends)
		}
	}

	svc.safeCheck = fakeSafeCheck{}
	runs.createErr = errors.New("database away")
	run := simulation.NewSimulationRun(sim.TenantID(), sim.ID())
	run.Start()
	if _, err := svc.tryDispatchLive(t.Context(), sim.TenantID(), sim, run); err == nil {
		t.Error("a check was sent, its run was lost, and nobody is told")
	}
}
