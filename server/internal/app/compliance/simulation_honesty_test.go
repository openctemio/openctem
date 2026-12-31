package compliance

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/simulation"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func newSim(t *testing.T, typ simulation.SimulationType, cfg map[string]any) *simulation.Simulation {
	t.Helper()
	sim, err := simulation.NewSimulation(shared.NewID(), "test-sim", typ)
	if err != nil {
		t.Fatalf("NewSimulation: %v", err)
	}
	if cfg != nil {
		if err := sim.SetConfig(cfg, nil, nil); err != nil {
			t.Fatalf("SetConfig: %v", err)
		}
	}
	return sim
}

// A run that sends nothing says what the controls should do ("expected"), never
// that something was detected or got through, and is flagged as not verified.
func TestExecuteSimulation_AlwaysFlaggedUnverified(t *testing.T) {
	svc := &SimulationService{logger: logger.NewNop()}

	cases := []struct {
		name string
		typ  simulation.SimulationType
		cfg  map[string]any
	}{
		{"atomic_with_source", simulation.SimulationTypeAtomic, map[string]any{"detection_source": "Splunk"}},
		{"atomic_no_source", simulation.SimulationTypeAtomic, nil},
		{"campaign", simulation.SimulationTypeCampaign, nil},
		{"control_test", simulation.SimulationTypeControlTest, nil},
		{"dry_run", simulation.SimulationTypeAtomic, map[string]any{"dry_run": true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, detection, prevention, output := svc.executeSimulationTechnique(newSim(t, tc.typ, tc.cfg))
			if result != simulation.RunResultExpected {
				t.Errorf("result = %q, want expected: nothing was sent", result)
			}
			for _, word := range []string{detection, prevention} {
				if word == "" || len(word) > 20 {
					t.Errorf("%q does not fit its column", word)
				}
			}
			for _, key := range []string{simulation.OutputDetectionDetail, simulation.OutputPreventionDetail} {
				if s, _ := output[key].(string); s == "" {
					t.Errorf("output has no %s", key)
				}
			}

			if output["verified"] != false {
				t.Errorf("output.verified = %v, want false (no live execution)", output["verified"])
			}
			if output["execution_mode"] != "simulated" {
				t.Errorf("output.execution_mode = %v, want simulated", output["execution_mode"])
			}
			if output["disclaimer"] == nil || output["disclaimer"] == "" {
				t.Error("output must carry a disclaimer that no live execution occurred")
			}
		})
	}
}

// A configured detection source is an EXPECTATION, not proof — detection_validated
// must be false because nothing was actually exercised.
func TestExecuteSimulation_ConfiguredSourceIsNotValidated(t *testing.T) {
	svc := &SimulationService{logger: logger.NewNop()}
	_, _, _, output := svc.executeSimulationTechnique(
		newSim(t, simulation.SimulationTypeAtomic, map[string]any{"detection_source": "Splunk"}),
	)
	if output["detection_validated"] != false {
		t.Errorf("detection_validated = %v, want false (config presence is not validation)", output["detection_validated"])
	}
}
