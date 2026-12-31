package compliance

import (
	"context"
	"fmt"
	"reflect"

	"github.com/openctemio/openctem/server/internal/app/actscope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/simulation"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// SafeCheckDispatcher dispatches a real, non-intrusive safe-check probe for a
// simulation run against a target asset (RFC-012 Phase 1b). Implemented by
// *validation.RunService. When wired, a network-addressable, safe-checkable
// simulation runs for real on a sensor; the completion hook finalizes the run.
type SafeCheckDispatcher interface {
	DispatchSimulationCheck(ctx context.Context, tenantID, simRunID, assetID shared.ID, technique string) (shared.ID, error)
	// CanCheckSimulation is nil when such a check would be sent now. Nothing
	// is sent.
	CanCheckSimulation(ctx context.Context, tenantID, assetID shared.ID, technique string) error
}

// SimulationActScope decides which targets the acting user may probe
// (*actscope.Checker).
type SimulationActScope interface {
	Check(ctx context.Context, in actscope.Input) (*actscope.Decision, error)
}

// SimulationAssetRefs admits asset ids that are live assets of the tenant the
// request's caller may see (*datascope.Enforcer).
type SimulationAssetRefs interface {
	FilterAssetRefs(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (func(shared.ID) bool, error)
}

// ErrSimulationTargetNotFound is the one answer for a target the caller may
// not probe: not an asset of the tenant, outside their data scope, or a free
// text target outside their act scope (research 21b H4, RFC-050 W3).
var ErrSimulationTargetNotFound = fmt.Errorf("%w: a target asset was not found", shared.ErrNotFound)

// SimulationService manages attack simulations and control tests.
type SimulationService struct {
	actScope    SimulationActScope
	assetRefs   SimulationAssetRefs
	simRepo     simulation.SimulationRepository
	runRepo     simulation.RunRepository
	controlRepo simulation.ControlTestRepository
	safeCheck   SafeCheckDispatcher // optional: real dispatch
	logger      *logger.Logger
}

// NewSimulationService creates a new simulation service.
func NewSimulationService(simRepo simulation.SimulationRepository, controlRepo simulation.ControlTestRepository, log *logger.Logger) *SimulationService {
	return &SimulationService{simRepo: simRepo, controlRepo: controlRepo, logger: log}
}

// SetActScope wires the act-scope rule for simulation targets. Both checks are
// needed to create, update or run a simulation with targets; without them a
// simulation with targets is refused (fail closed).
func (s *SimulationService) SetActScope(c SimulationActScope, refs SimulationAssetRefs) {
	s.actScope = c
	s.assetRefs = refs
}

// refuseTargetsOutOfActScope applies the scan act-scope rule to simulation
// targets: an asset-id target must be a live asset of the tenant that the
// acting user may act on; a free-text target goes through the act-scope check
// (restricted members only inventory assets in scope, unrestricted callers
// only names inside the scoping allowlist). Checked at create, update and run,
// so a run after the actor's scope shrank is refused too.
func (s *SimulationService) refuseTargetsOutOfActScope(ctx context.Context, tenantID shared.ID, actorID string, targets []string) error {
	if len(targets) == 0 {
		return nil
	}
	if s.actScope == nil || s.assetRefs == nil {
		return ErrSimulationTargetNotFound
	}
	ids := make([]shared.ID, 0, len(targets))
	names := make([]string, 0, len(targets))
	for _, t := range targets {
		if id, err := shared.IDFromString(t); err == nil && !id.IsZero() {
			ids = append(ids, id)
			continue
		}
		names = append(names, t)
	}
	var actor *shared.ID
	if a, err := shared.IDFromString(actorID); err == nil && !a.IsZero() {
		actor = &a
	}
	if len(ids) > 0 {
		admit, err := s.assetRefs.FilterAssetRefs(ctx, tenantID, ids)
		if err != nil {
			return fmt.Errorf("check simulation targets: %w", err)
		}
		for _, id := range ids {
			if !admit(id) {
				return ErrSimulationTargetNotFound
			}
		}
	}
	d, err := s.actScope.Check(ctx, actscope.Input{TenantID: tenantID, FallbackUser: actor, Targets: names, AssetIDs: ids})
	if err != nil {
		return fmt.Errorf("check simulation targets: %w", err)
	}
	if d.Refused() {
		return ErrSimulationTargetNotFound
	}
	return nil
}

// SetRunRepo sets the run repository (optional — nil disables run persistence).
func (s *SimulationService) SetRunRepo(repo simulation.RunRepository) {
	s.runRepo = repo
}

// SetSafeCheckDispatcher wires the real safe-check dispatcher. When set, an
// eligible simulation (network-addressable target + safe-checkable technique)
// runs for real and returns a "running" run finalized asynchronously; otherwise
// it falls back to the clearly-labeled synthetic path.
//
// A typed-nil is rejected. Storing a nil *validation.RunService in this
// interface makes the interface itself non-nil, so the `s.safeCheck == nil`
// guard in tryDispatchLive passes and the call panics on the nil receiver
// instead of falling back. That is exactly what happened: the composition root
// called this setter 14 lines before assigning the service, and every
// simulation carrying a target asset 500'd. Refusing nil here means a
// mis-ordered wiring degrades to the synthetic path — the documented fallback —
// rather than crashing.
func (s *SimulationService) SetSafeCheckDispatcher(d SafeCheckDispatcher) {
	if d == nil || reflect.ValueOf(d).Kind() == reflect.Ptr && reflect.ValueOf(d).IsNil() {
		return
	}
	s.safeCheck = d
}

// ─── Simulation CRUD ───

// CreateSimulationInput holds input for creating a simulation.
type CreateSimulationInput struct {
	TenantID           string
	Name               string
	Description        string
	SimulationType     string
	MitreTactic        string
	MitreTechniqueID   string
	MitreTechniqueName string
	TargetAssets       []string
	Config             map[string]any
	Tags               []string
	ActorID            string
}

// CreateSimulation creates a new attack simulation.
func (s *SimulationService) CreateSimulation(ctx context.Context, input CreateSimulationInput) (*simulation.Simulation, error) {
	tid, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	sim, err := simulation.NewSimulation(tid, input.Name, simulation.SimulationType(input.SimulationType))
	if err != nil {
		return nil, err
	}

	if err := s.refuseTargetsOutOfActScope(ctx, tid, input.ActorID, input.TargetAssets); err != nil {
		return nil, err
	}

	sim.Update(input.Name, input.Description)
	sim.SetMITRE(input.MitreTactic, input.MitreTechniqueID, input.MitreTechniqueName)
	if err := sim.SetConfig(input.Config, input.TargetAssets, input.Tags); err != nil {
		return nil, err
	}

	if input.ActorID != "" {
		actorID, _ := shared.IDFromString(input.ActorID)
		sim.SetCreatedBy(actorID)
	}

	if err := s.simRepo.Create(ctx, sim); err != nil {
		return nil, fmt.Errorf("failed to create simulation: %w", err)
	}

	return sim, nil
}

// GetSimulation retrieves a simulation by ID.
func (s *SimulationService) GetSimulation(ctx context.Context, tenantID, simID string) (*simulation.Simulation, error) {
	tid, _ := shared.IDFromString(tenantID)
	sid, _ := shared.IDFromString(simID)
	return s.simRepo.GetByID(ctx, tid, sid)
}

// ListSimulations lists simulations with filtering.
func (s *SimulationService) ListSimulations(ctx context.Context, tenantID string, filter simulation.SimulationFilter, page pagination.Pagination) (pagination.Result[*simulation.Simulation], error) {
	tid, _ := shared.IDFromString(tenantID)
	filter.TenantID = &tid
	return s.simRepo.List(ctx, filter, page)
}

// simulationTechniqueCounter is the part of the simulation repository that
// counts by ATT&CK technique.
type simulationTechniqueCounter interface {
	CountByTechnique(ctx context.Context, tenantID shared.ID) ([]simulation.TechniqueCount, error)
}

// CountSimulationTechniques counts all simulations of the organization per
// ATT&CK technique and last result.
func (s *SimulationService) CountSimulationTechniques(ctx context.Context, tenantID string) ([]simulation.TechniqueCount, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	counter, ok := s.simRepo.(simulationTechniqueCounter)
	if !ok {
		return nil, fmt.Errorf("%w: simulation repository not configured", shared.ErrValidation)
	}
	return counter.CountByTechnique(ctx, tid)
}

// UpdateSimulationInput holds input for updating a simulation.
type UpdateSimulationInput struct {
	TenantID           string
	SimulationID       string
	Name               string
	Description        string
	MitreTactic        string
	MitreTechniqueID   string
	MitreTechniqueName string
	TargetAssets       []string
	Config             map[string]any
	Tags               []string
	ActorID            string
}

// UpdateSimulation updates a simulation.
func (s *SimulationService) UpdateSimulation(ctx context.Context, input UpdateSimulationInput) (*simulation.Simulation, error) {
	tid, _ := shared.IDFromString(input.TenantID)
	sid, _ := shared.IDFromString(input.SimulationID)

	sim, err := s.simRepo.GetByID(ctx, tid, sid)
	if err != nil {
		return nil, err
	}
	if err := s.refuseTargetsOutOfActScope(ctx, tid, input.ActorID, input.TargetAssets); err != nil {
		return nil, err
	}

	sim.Update(input.Name, input.Description)
	sim.SetMITRE(input.MitreTactic, input.MitreTechniqueID, input.MitreTechniqueName)
	if err := sim.SetConfig(input.Config, input.TargetAssets, input.Tags); err != nil {
		return nil, err
	}

	if err := s.simRepo.Update(ctx, sim); err != nil {
		return nil, fmt.Errorf("failed to update simulation: %w", err)
	}

	return sim, nil
}

// DeleteSimulation deletes a simulation.
func (s *SimulationService) DeleteSimulation(ctx context.Context, tenantID, simID string) error {
	tid, _ := shared.IDFromString(tenantID)
	sid, _ := shared.IDFromString(simID)
	return s.simRepo.Delete(ctx, tid, sid)
}

// ─── Control Test CRUD ───

var errControlRepoNotConfigured = fmt.Errorf("%w: control test repository not configured", shared.ErrValidation)

// CreateControlTestInput holds input for creating a control test.
type CreateControlTestInput struct {
	TenantID       string
	Name           string
	Description    string
	Framework      string
	ControlID      string
	ControlName    string
	Category       string
	TestProcedure  string
	ExpectedResult string
	RiskLevel      string
	Tags           []string
}

// CreateControlTest creates a new control test.
func (s *SimulationService) CreateControlTest(ctx context.Context, input CreateControlTestInput) (*simulation.ControlTest, error) {
	if s.controlRepo == nil {
		return nil, errControlRepoNotConfigured
	}
	tid, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	ct, err := simulation.NewControlTest(tid, input.Name, input.Framework, input.ControlID)
	if err != nil {
		return nil, err
	}

	ct.Update(input.Name, input.Description, input.ControlName, input.Category)
	ct.SetTestDetails(input.TestProcedure, input.ExpectedResult)

	if err := s.controlRepo.Create(ctx, ct); err != nil {
		return nil, fmt.Errorf("failed to create control test: %w", err)
	}

	return ct, nil
}

// GetControlTest retrieves a control test by ID.
func (s *SimulationService) GetControlTest(ctx context.Context, tenantID, ctID string) (*simulation.ControlTest, error) {
	if s.controlRepo == nil {
		return nil, errControlRepoNotConfigured
	}
	tid, _ := shared.IDFromString(tenantID)
	cid, _ := shared.IDFromString(ctID)
	return s.controlRepo.GetByID(ctx, tid, cid)
}

// ListControlTests lists control tests with filtering.
func (s *SimulationService) ListControlTests(ctx context.Context, tenantID string, filter simulation.ControlTestFilter, page pagination.Pagination) (pagination.Result[*simulation.ControlTest], error) {
	if s.controlRepo == nil {
		return pagination.Result[*simulation.ControlTest]{}, errControlRepoNotConfigured
	}
	tid, _ := shared.IDFromString(tenantID)
	filter.TenantID = &tid
	return s.controlRepo.List(ctx, filter, page)
}

// GetControlTestStats returns aggregated stats per framework.
func (s *SimulationService) GetControlTestStats(ctx context.Context, tenantID string) ([]simulation.FrameworkStats, error) {
	if s.controlRepo == nil {
		return nil, errControlRepoNotConfigured
	}
	tid, _ := shared.IDFromString(tenantID)
	return s.controlRepo.GetStatsByFramework(ctx, tid)
}

// DeleteControlTest deletes a control test.
func (s *SimulationService) DeleteControlTest(ctx context.Context, tenantID, ctID string) error {
	if s.controlRepo == nil {
		return errControlRepoNotConfigured
	}
	tid, _ := shared.IDFromString(tenantID)
	cid, _ := shared.IDFromString(ctID)
	return s.controlRepo.Delete(ctx, tid, cid)
}

// RecordControlTestResult records a test result.
type RecordControlTestResultInput struct {
	TenantID   string
	ControlID  string
	Status     string
	Evidence   string
	Notes      string
	TestedByID string
}

// RecordControlTestResult records a test result. It also returns the status
// the test had before.
func (s *SimulationService) RecordControlTestResult(ctx context.Context, input RecordControlTestResultInput) (*simulation.ControlTest, simulation.ControlTestStatus, error) {
	if s.controlRepo == nil {
		return nil, "", errControlRepoNotConfigured
	}
	tid, _ := shared.IDFromString(input.TenantID)
	cid, _ := shared.IDFromString(input.ControlID)
	testerID, _ := shared.IDFromString(input.TestedByID)

	ct, err := s.controlRepo.GetByID(ctx, tid, cid)
	if err != nil {
		return nil, "", err
	}
	before := ct.Status()

	if err := ct.RecordResult(simulation.ControlTestStatus(input.Status), input.Evidence, input.Notes, testerID); err != nil {
		return nil, "", err
	}

	if err := s.controlRepo.Update(ctx, ct); err != nil {
		return nil, "", fmt.Errorf("failed to record control test result: %w", err)
	}

	return ct, before, nil
}

// ─── Simulation Execution ───

// RunSimulation creates a new run for a simulation and executes it.
// For atomic simulations, execution is inline (technique check + detection validation).
// For campaign simulations, this starts the first step and tracks progress.
func (s *SimulationService) RunSimulation(ctx context.Context, tenantID, simID, actorID string) (*simulation.SimulationRun, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	sid, err := shared.IDFromString(simID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid simulation id", shared.ErrValidation)
	}

	sim, err := s.simRepo.GetByID(ctx, tid, sid)
	if err != nil {
		return nil, err
	}

	if sim.Status() != simulation.SimulationStatusActive {
		return nil, fmt.Errorf("%w: simulation must be active to run", shared.ErrValidation)
	}
	// Re-checked at every run: the actor's scope may have shrunk since the
	// simulation was saved (research 21b H4).
	if err := s.refuseTargetsOutOfActScope(ctx, tid, actorID, sim.TargetAssets()); err != nil {
		return nil, err
	}

	// Create the run
	run := simulation.NewSimulationRun(tid, sid)
	if actorID != "" {
		aid, _ := shared.IDFromString(actorID)
		run.SetTriggeredBy(aid)
	}

	// Start execution
	run.Start()

	// RFC-012 Phase 1b: attempt a REAL safe-check dispatch first. Eligible when
	// a dispatcher is wired and the simulation has a network-addressable target
	// with a safe-checkable technique. On success the run stays "running" and is
	// finalized asynchronously by the command-completion hook; otherwise fall
	// through to the clearly-labeled synthetic path below.
	if sent, err := s.tryDispatchLive(ctx, tid, sim, run); err != nil || sent {
		return run, err
	}

	// Execute the simulation technique
	result, detection, prevention, output := s.executeSimulationTechnique(sim)

	// Complete the run with results
	run.Complete(result, detection, prevention, output)

	// Persist the run
	if s.runRepo != nil {
		if err := s.runRepo.Create(ctx, run); err != nil {
			return nil, fmt.Errorf("failed to persist simulation run: %w", err)
		}
	}

	sim.RecordExpectation()
	if err := s.simRepo.Update(ctx, sim); err != nil {
		s.logger.Warn("failed to update simulation after run", "error", err)
	}

	s.logger.Info("simulation run completed",
		"simulation_id", simID,
		"run_id", run.ID().String(),
		"result", string(result),
		"detection", detection,
	)

	return run, nil
}

// SendsTraffic reports whether running the simulation now would send a check
// to its target. When it would not, a run only works out what the controls
// should do.
func (s *SimulationService) SendsTraffic(ctx context.Context, sim *simulation.Simulation) bool {
	target, ok := s.liveTarget(sim)
	return ok && s.safeCheck.CanCheckSimulation(ctx, sim.TenantID(), target, sim.MitreTechniqueID()) == nil
}

// liveTarget is the asset a real check of the simulation goes to; false when
// no check can be sent.
func (s *SimulationService) liveTarget(sim *simulation.Simulation) (shared.ID, bool) {
	targets := sim.TargetAssets()
	if s.safeCheck == nil || s.runRepo == nil || len(targets) == 0 {
		return shared.ID{}, false
	}
	id, err := shared.IDFromString(targets[0])
	return id, err == nil
}

// sentRuns counts the completed runs of the simulation that sent a check.
func (s *SimulationService) sentRuns(ctx context.Context, sim *simulation.Simulation) int {
	tid, sid := sim.TenantID(), sim.ID()
	res, err := s.runRepo.List(ctx, simulation.RunFilter{TenantID: &tid, SimulationID: &sid, Sent: true}, pagination.New(1, 1))
	if err != nil {
		s.logger.Warn("count simulation runs", "error", err)
		return sim.TotalRuns() + 1
	}
	return int(res.Total)
}

// resultRates maps the result of a check that was sent to (detectionRate,
// preventionRate) for the simulation's rolling stats.
func resultRates(result simulation.RunResult) (detection, prevention float64) {
	switch result {
	case simulation.RunResultDetected:
		return 1.0, 0.0
	case simulation.RunResultPrevented:
		return 0.0, 1.0
	default:
		return 0.0, 0.0
	}
}

// tryDispatchLive sends a real safe-check for the run when it can: true when a
// job was enqueued and the run is kept as "running", to be finalized by the
// completion hook; false when nothing was sent (no dispatcher, no target, a
// target without a network address, a technique no check covers, no sensor).
// A check that was sent for a run that could not be kept is an error, so it is
// never recorded as "nothing was sent".
func (s *SimulationService) tryDispatchLive(ctx context.Context, tenantID shared.ID, sim *simulation.Simulation, run *simulation.SimulationRun) (bool, error) {
	assetID, ok := s.liveTarget(sim)
	if !ok {
		return false, nil
	}

	cmdID, err := s.safeCheck.DispatchSimulationCheck(ctx, tenantID, run.ID(), assetID, sim.MitreTechniqueID())
	if err != nil {
		s.logger.Debug("simulation live dispatch not applicable; using synthetic path",
			"simulation_id", sim.ID().String(), "reason", err.Error())
		return false, nil
	}

	run.SetOutput(map[string]any{
		"execution_mode": "live",
		"verified":       true,
		"command_id":     cmdID.String(),
		"technique_id":   sim.MitreTechniqueID(),
		"target_asset":   assetID.String(),
		"status":         "dispatched — awaiting sensor safe-check result",
	})
	if err := s.runRepo.Create(ctx, run); err != nil {
		return false, fmt.Errorf("keep the run of a check that was sent: %w", err)
	}
	s.logger.Info("simulation dispatched for live safe-check",
		"simulation_id", sim.ID().String(), "run_id", run.ID().String(), "command_id", cmdID.String())
	return true, nil
}

// FinalizeRun completes a running simulation run from a real sensor safe-check
// outcome (RFC-012 Phase 1b — called by the command-completion hook). It maps
// the reachability outcome to a run result, updates the run + the simulation's
// rolling stats. Idempotent-friendly: a run that is no longer running is left
// untouched.
func (s *SimulationService) FinalizeRun(ctx context.Context, tenantID, runID shared.ID, outcome, summary string) error {
	if s.runRepo == nil {
		return fmt.Errorf("%w: simulation run repository not configured", shared.ErrValidation)
	}
	run, err := s.runRepo.GetByID(ctx, tenantID, runID)
	if err != nil {
		return err
	}
	if run.Status() != simulation.RunStatusRunning {
		// Already finalized (duplicate completion) — nothing to do.
		return nil
	}

	live := mapOutcomeToResult(outcome)
	output := map[string]any{
		"execution_mode": "live",
		"verified":       true,
		"outcome":        outcome,
		"summary":        summary,
		// A live safe-check measures REACHABILITY. It does not observe a
		// control reacting, so this run carries no detection verdict.
		// The Phase-0 synthetic path already flagged this; the Phase-1b
		// live path did not, and its detection/prevention strings read
		// as if a control had been graded. Whether anything detected the
		// activity is answered separately by
		// validation_evidence.detection_status.
		"detection_validated": false,
		"disclaimer": "Live reachability probe only. 'detected'/'bypassed' here describe whether the " +
			"target was reachable, NOT whether a security control observed the activity. See " +
			"validation_evidence.detection_status for the detection verdict.",
		simulation.OutputDetectionDetail:  live.detectionDetail,
		simulation.OutputPreventionDetail: live.preventionDetail,
	}
	run.Complete(live.result, live.detection, live.prevention, output)
	if err := s.runRepo.Update(ctx, run); err != nil {
		return fmt.Errorf("failed to finalize simulation run: %w", err)
	}

	// Roll the simulation's stats forward (best-effort).
	if sim, gerr := s.simRepo.GetByID(ctx, tenantID, run.SimulationID()); gerr == nil {
		det, prev := resultRates(live.result)
		sim.RecordRun(string(live.result), s.sentRuns(ctx, sim), det, prev)
		if uerr := s.simRepo.Update(ctx, sim); uerr != nil {
			s.logger.Warn("failed to update simulation stats after live finalize", "error", uerr)
		}
	}
	s.logger.Info("simulation run finalized from live safe-check",
		"run_id", runID.String(), "outcome", logger.SanitizeValue(outcome), "result", string(live.result))
	return nil
}

// liveOutcome is what a real safe-check says of a run. A reachability probe
// never observes a control reacting, so the detection is never assessed: that
// question is answered by validation_evidence.detection_status
// (app/validation/detection.go).
type liveOutcome struct {
	result                            simulation.RunResult
	detection, prevention             string
	detectionDetail, preventionDetail string
}

// mapOutcomeToResult translates a validation safe-check outcome (reachability
// semantics) into a simulation run result:
//   - not_detected: prevented (target unreachable; control/segmentation held)
//   - detected: bypassed (target reachable; technique path is open)
//   - inconclusive: partial
//   - error/other: error
func mapOutcomeToResult(outcome string) liveOutcome {
	out := liveOutcome{detection: simulation.ObservedNotAssessed,
		detectionDetail: "The check measures whether the target can be reached, not whether a control saw it."}
	switch outcome {
	case "not_detected":
		out.result, out.prevention = simulation.RunResultPrevented, simulation.ObservedNotReachable
		out.preventionDetail = "The target could not be reached, so the path of the technique is closed."
	case "detected":
		out.result, out.prevention = simulation.RunResultBypassed, simulation.ObservedReachable
		out.preventionDetail = "The target could be reached, so the path of the technique is open."
	case "inconclusive":
		out.result, out.prevention = simulation.RunResultPartial, simulation.ObservedInconclusive
		out.preventionDetail = "The check could not tell whether the target can be reached."
	default:
		out.result, out.prevention = simulation.RunResultError, simulation.ObservedNotRun
		out.detectionDetail, out.preventionDetail = "The check did not complete.", "The check did not complete."
	}
	return out
}

// executeSimulationTechnique works out from the simulation's settings what the
// controls should do. Nothing is sent and no control is exercised, so the
// result is always RunResultExpected, whatever the settings say.
func (s *SimulationService) executeSimulationTechnique(sim *simulation.Simulation) (
	result simulation.RunResult, detection, prevention string, output map[string]any,
) {
	output = map[string]any{
		"technique_id":        sim.MitreTechniqueID(),
		"technique_name":      sim.MitreTechniqueName(),
		"tactic":              sim.MitreTactic(),
		"simulation_type":     string(sim.SimulationType()),
		"verified":            false,
		"execution_mode":      "simulated",
		"detection_validated": false,
		"disclaimer":          "Nothing was sent. This is what the controls should do according to the settings of the simulation, not what they did.",
	}
	if dryRun, ok := sim.Config()["dry_run"].(bool); ok && dryRun {
		output["dry_run"] = true
	}

	var detail, prevented string
	detection, prevention = simulation.ObservedPartlyExpected, simulation.ObservedNotAssessed
	prevented = "The settings do not say whether a control should stop the technique."
	switch sim.SimulationType() {
	case simulation.SimulationTypeAtomic:
		// A configured detection source means the organization expects coverage;
		// it is no proof that the technique was caught.
		if source, _ := sim.Config()["detection_source"].(string); source != "" {
			output["detection_source"] = source
			detection, detail = simulation.ObservedExpected, fmt.Sprintf("%s should detect the technique.", source)
		} else {
			detection, detail = simulation.ObservedNotExpected, "No detection source is set, so nothing is expected to detect the technique."
		}
	case simulation.SimulationTypeCampaign:
		output["campaign_steps"] = len(sim.TargetAssets())
		detail = "The steps of the campaign were not run."
	case simulation.SimulationTypeControlTest:
		output["control_test"] = true
		detection, detail = simulation.ObservedExpected, "The control under test should detect the technique."
	default:
		detection, detail = simulation.ObservedNotAssessed, "The kind of simulation is not known."
	}
	output[simulation.OutputDetectionDetail], output[simulation.OutputPreventionDetail] = detail, prevented
	return simulation.RunResultExpected, detection, prevention, output
}

// ListSimulationRuns lists runs for a specific simulation.
func (s *SimulationService) ListSimulationRuns(ctx context.Context, tenantID, simID string, page pagination.Pagination) (pagination.Result[*simulation.SimulationRun], error) {
	if s.runRepo == nil {
		return pagination.Result[*simulation.SimulationRun]{}, nil
	}
	tid, _ := shared.IDFromString(tenantID)
	sid, _ := shared.IDFromString(simID)
	return s.runRepo.List(ctx, simulation.RunFilter{TenantID: &tid, SimulationID: &sid}, page)
}
