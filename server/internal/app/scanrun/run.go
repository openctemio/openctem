package scanrun

import (
	"maps"
	"time"

	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	scandom "github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanprofile"
	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// ========== Run Operations (Orchestration) ==========

// TriggerRunInput represents the input for triggering a scan workflow.
type TriggerRunInput struct {
	TenantID    string         `json:"tenant_id" validate:"required,uuid"`
	TemplateID  string         `json:"template_id" validate:"required,uuid"`
	AssetID     string         `json:"asset_id" validate:"omitempty,uuid"`
	TriggerType string         `json:"trigger_type" validate:"omitempty,oneof=manual schedule webhook api"`
	TriggeredBy string         `json:"triggered_by"`
	Context     map[string]any `json:"context"`
}

// TriggerPipeline starts a new pipeline run.
// Uses atomic CreateRunIfUnderLimit to prevent race conditions in concurrent run limits.
// If the template is a system template, it will be auto-cloned for the tenant first.
func (s *Service) TriggerPipeline(ctx context.Context, input TriggerRunInput) (*scanrun.Run, error) {
	s.logger.Info("triggering scan run", "template_id", input.TemplateID)

	// Get template with steps
	// A template is usable iff it is a system template (shared, auto-cloned
	// below) or it belongs to the caller's tenant: GetTemplateWithSteps answers
	// not found for another tenant's private workflow.
	template, err := s.GetTemplateWithSteps(ctx, input.TenantID, input.TemplateID)
	if err != nil {
		return nil, err
	}

	// Handle system templates: auto-clone for the tenant
	// System templates cannot be triggered directly - they must be cloned first
	// to ensure proper tenant isolation and tracking
	if template.IsSystemTemplate {
		s.logger.Info("triggering system template - checking for existing clone",
			"system_template_id", template.ID.String(),
			"tenant_id", input.TenantID)

		tenantUUID, _ := shared.IDFromString(input.TenantID)

		// Check if tenant already has a clone of this system template
		// Look for a template with the same name (system templates use consistent names)
		existingClone, err := s.templateRepo.GetByName(ctx, tenantUUID, template.Name, template.Version)
		if err == nil && existingClone != nil && !existingClone.IsSystemTemplate {
			// Found existing clone - use it
			s.logger.Info("using existing clone of system template",
				"clone_id", existingClone.ID.String(),
				"system_template_id", template.ID.String())

			// Get clone with steps
			template, err = s.templateRepo.GetWithSteps(ctx, existingClone.ID)
			if err != nil {
				return nil, fmt.Errorf("failed to get cloned template with steps: %w", err)
			}

			// SECURITY: Validate tools for existing clone too
			// Tools may have been disabled/removed since the clone was created
			if err := s.ValidateToolReferences(ctx, template, tenantUUID); err != nil {
				return nil, fmt.Errorf("cloned template uses unavailable tools: %w", err)
			}
		} else {
			// No existing clone - validate tools BEFORE cloning to avoid creating orphan clones
			s.logger.Info("validating system template tools before cloning",
				"system_template_id", template.ID.String())

			if err := s.ValidateToolReferences(ctx, template, tenantUUID); err != nil {
				return nil, fmt.Errorf("system template uses unavailable tools: %w", err)
			}

			// Create clone
			s.logger.Info("auto-cloning system template for trigger",
				"system_template_id", template.ID.String())

			cloneInput := CloneSystemTemplateInput{
				TenantID:         input.TenantID,
				SystemTemplateID: input.TemplateID,
				NewName:          template.Name, // Keep same name
			}

			clonedTemplate, err := s.CloneSystemTemplate(ctx, cloneInput)
			if err != nil {
				return nil, fmt.Errorf("failed to clone system template: %w", err)
			}

			template = clonedTemplate
			s.logger.Info("created new clone for system template",
				"cloned_template_id", template.ID.String())
		}
	}

	if template.RetiredAt != nil {
		return nil, scanworkflow.ErrScanWorkflowRetired
	}

	// Verify template is active
	if !template.IsActive {
		return nil, shared.NewDomainError("INACTIVE", "this scan workflow is not active", shared.ErrValidation)
	}

	// Validate steps
	if err := template.ValidateSteps(); err != nil {
		return nil, err
	}

	tenantID, _ := shared.IDFromString(input.TenantID)

	// The steps no tool here runs are skipped with their reasons and the run
	// goes on with the others; only a run in which no step can run is
	// refused (NO_RUNNABLE_STEPS). A step that cannot be planned at all
	// still refuses.
	skips, err := s.StepToolSkips(ctx, template, tenantID)
	if err != nil {
		s.logger.Warn("scan workflow tool validation failed",
			"template_id", template.ID.String(),
			"error", err)
		return nil, err
	}
	scanapp.SkipDependents(template.Steps, skips, template.Settings.ContinueOnFailedDependency, nil)
	if len(skips) > 0 && len(skips) >= len(template.Steps) {
		return nil, scanapp.NoRunnableStepsError(template.Name, template.Steps, skips)
	}

	// The run's asset_id is stored on the run and copied into every step
	// command's payload, so it must be a live asset of this tenant that the
	// caller may see (scan_runs.asset_id references assets(id) without
	// the tenant; research doc 21b, C4). A workflow trigger has no user in
	// the context and gets the tenant check only. A malformed id is refused
	// rather than silently dropped; a refused one answers like an unknown one.
	var assetID *shared.ID
	if input.AssetID != "" {
		aid, err := shared.IDFromString(input.AssetID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid asset id", shared.ErrValidation)
		}
		if s.assetRefChecker == nil {
			return nil, ErrRunAssetNotFound
		}
		if err := s.assetRefChecker.AssertAssetRef(ctx, tenantID, aid); err != nil {
			return nil, ErrRunAssetNotFound
		}
		assetID = &aid
	}

	triggerType := scanworkflow.TriggerType(input.TriggerType)
	if triggerType == "" {
		triggerType = scanworkflow.TriggerTypeManual
	}

	// The run's targets reach every step command; check them the way a scan
	// trigger does (private-range policy, scope exclusions, scan zones).
	runContext, err := s.gateRunContext(attribution.WithPlacement(ctx, s.runStartPlacement(ctx, tenantID, template)), tenantID, input.TriggeredBy, input.Context)
	if err != nil {
		s.logger.Warn("scan workflow run refused by the target gate",
			"template_id", template.ID.String(), "error", err)
		return nil, err
	}

	// Create scan run
	run, err := scanrun.NewRun(template.ID, tenantID, assetID, triggerType, input.TriggeredBy, runContext)
	if err != nil {
		return nil, err
	}
	run.SetTotalSteps(len(template.Steps))
	if err := scanrun.PinWorkflow(ctx, s.versions, run, template); err != nil {
		return nil, err
	}

	// FIXED: Use atomic CreateRunIfUnderLimit to prevent race conditions
	// This atomically checks concurrent run limits AND creates the run in a single transaction.
	// Previously, the check-then-create pattern allowed race conditions where multiple
	// concurrent triggers could bypass the limits.
	if err := s.runRepo.CreateRunIfUnderLimit(ctx, run, MaxConcurrentRunsPerScanWorkflow, MaxConcurrentRunsPerTenant); err != nil {
		return nil, err
	}

	// Create step runs
	for _, step := range template.Steps {
		stepRun := scanrun.NewStepRunForStep(run.ID, step)
		if skip, ok := skips[step.StepKey]; ok {
			stepRun.SkipWithCode(skip.Reason, skip.Code)
		}
		if err := s.stepRunRepo.Create(ctx, stepRun); err != nil {
			return nil, err
		}
		run.AddStepRun(stepRun)
	}

	// Start the scan workflow
	run.Start()
	if err := s.runRepo.Update(ctx, run); err != nil {
		return nil, err
	}

	// Record metrics
	metrics.ScanRunsTotal.WithLabelValues("running").Inc()
	metrics.ScanRunsInProgress.WithLabelValues().Inc()

	// Schedule initial runnable steps (no dependencies)
	// This creates commands that sensors will poll and execute
	if err := s.scheduleRunnableSteps(ctx, run, template); err != nil {
		s.logger.Error("failed to schedule initial steps", "error", err)
	}

	// Audit log: scan workflow triggered
	s.logAudit(ctx, AuditContext{TenantID: input.TenantID, ActorID: input.TriggeredBy},
		NewSuccessEvent(audit.ActionScanRunTriggered, audit.ResourceTypeScanRun, run.ID.String()).
			WithResourceName(template.Name).
			WithMessage(fmt.Sprintf("Scan workflow '%s' triggered", template.Name)).
			WithMetadata("trigger_type", string(triggerType)).
			WithMetadata("template_id", template.ID.String()))

	return run, nil
}

// scheduleRunnableSteps creates commands for steps that are ready to run.
// Sensors will poll these commands and execute them.
// Respects MaxParallelSteps setting to limit concurrent step execution.
func (s *Service) scheduleRunnableSteps(ctx context.Context, run *scanrun.Run, template *scanworkflow.Workflow) error {
	s.logger.Info("scheduling runnable steps", "run_id", run.ID.String())

	// Get completed step keys
	stepRuns, err := s.stepRunRepo.GetByScanRunID(ctx, run.ID)
	if err != nil {
		return err
	}

	// A dependency gates a step only by producing results (completed, or
	// partial: some batches failed, the others' results are kept). Every
	// terminal step used to count as "completed" here, so a step whose
	// dependency had failed (or been skipped, or timed out) was queued anyway.
	//
	// With continue-on-failure, a dependency gates only by finishing: a
	// step runs once every dependency is terminal, on the seeds and on what
	// the dependencies that produced results found (the hop router reads
	// only those).
	continueOnFailure := template.Settings.ContinueOnFailedDependency
	succeededSteps := make(map[string]bool)
	runningSteps := 0
	for _, sr := range stepRuns {
		if sr.IsComplete() {
			if sr.Status.ProducedResults() || continueOnFailure {
				succeededSteps[sr.StepKey] = true
			}
		} else if sr.IsRunning() || sr.IsQueued() {
			runningSteps++
		}
	}
	completedSteps := succeededSteps

	// Get max parallel steps from template settings (default 3)
	maxParallel := template.Settings.MaxParallelSteps
	if maxParallel <= 0 {
		maxParallel = 3
	}

	// Streams first (stream.go): waves of open streams, and steps that may
	// start on their predecessor's finished tasks.
	streams := s.advanceStreams(ctx, run, template, completedSteps, runningSteps, maxParallel)
	if streams.settled {
		return s.advanceRun(ctx, run, template)
	}
	runningSteps += streams.started
	splitForStream := s.streamingFor(template)

	// Get runnable steps (no pending dependencies)
	runnableSteps := template.GetRunnableSteps(completedSteps)
	settledInline := false

	for _, step := range runnableSteps {
		if streams.handled[step.StepKey] {
			continue
		}
		// Check if we've reached the max parallel limit
		if runningSteps >= maxParallel {
			s.logger.Info("max parallel steps reached, skipping remaining",
				"run_id", run.ID.String(),
				"running", runningSteps,
				"max", maxParallel)
			break
		}
		stepRun := run.GetStepRun(step.StepKey)
		if stepRun == nil {
			// Get from DB if not loaded
			stepRun, err = s.stepRunRepo.GetByStepKey(ctx, run.ID, step.StepKey)
			if err != nil {
				continue
			}
		}

		// Skip if already processed
		if !stepRun.IsPending() {
			continue
		}

		// Evaluate condition
		shouldRun := s.evaluateCondition(ctx, step, run, template)
		stepRun.SetConditionResult(shouldRun)

		if !shouldRun {
			stepRun.Skip(step.ConditionSkipReason())
			// FIXED: Don't silently suppress errors - log them instead
			if err := s.stepRunRepo.Update(ctx, stepRun); err != nil {
				s.logger.Error("failed to update skipped step run", "step_key", step.StepKey, "error", err)
			}
			continue
		}
		// A step above the scan's intensity is never dispatched (RFC-071);
		// its dependents are then skipped as blocked.
		if reason := scanapp.IntensitySkipReason(run, step); reason != "" {
			stepRun.Skip(reason)
			if err := s.stepRunRepo.Update(ctx, stepRun); err != nil {
				s.logger.Error("failed to skip a step above the scan's intensity", "step_key", step.StepKey, "error", err)
			}
			settledInline = true
			continue
		}
		// The run's depth decides whether the step runs (passive runs only
		// steps that send nothing to the targets; a step may start at a
		// deeper depth); its dependents are then skipped as blocked.
		if reason := depthSkipReason(run, step); reason != "" {
			stepRun.Skip(reason)
			if err := s.stepRunRepo.Update(ctx, stepRun); err != nil {
				s.logger.Error("failed to skip a step below its depth", "step_key", step.StepKey, "error", err)
			}
			settledInline = true
			continue
		}
		// Path discovery runs only while the organization has it on.
		if reason := s.pathDiscoverySkipReason(ctx, run, step); reason != "" {
			stepRun.Skip(reason)
			if err := s.stepRunRepo.Update(ctx, stepRun); err != nil {
				s.logger.Error("failed to skip a path discovery step", "step_key", step.StepKey, "error", err)
			}
			settledInline = true
			continue
		}

		// A step whose organization switch is off (screenshots) is skipped:
		// no job is created, so the sensor never takes the picture.
		if reason := s.stepGateReason(ctx, run, step); reason != "" {
			stepRun.Skip(reason)
			if err := s.stepRunRepo.Update(ctx, stepRun); err != nil {
				s.logger.Error("failed to skip a step its organization switch holds off", "step_key", step.StepKey, "error", err)
			}
			settledInline = true
			continue
		}

		// Queue the step - create a command that sensors can poll
		err := s.queueStepForExecutionWithSettings(ctx, run, step, stepRun, template.Settings, predecessorsOf(template, step),
			queueOpts{splitForStream: splitForStream && feedsStream(template, step)})
		var noInputs *noInputsError
		var tooClose *deadlineTooCloseError
		switch {
		case err == nil:
			runningSteps++
		case errors.Is(err, errStageDeferred):
			// A predecessor's report is still being ingested: the step stays
			// pending and is planned when the ingest commits (OnCommandIngested).
			s.logger.Info("chained step waits for its predecessors' ingest",
				"run_id", run.ID.String(), "step_key", step.StepKey)
		case errors.Is(err, errStageScopeWait):
			s.logScopeWait(run, step, err)
		case errors.Is(err, errStageAlreadyPlanned):
			// Another planner (a concurrent completion) planned it.
		case errors.As(err, &tooClose):
			s.settleStepDeadlineTooClose(ctx, run, stepRun, step.StepKey, tooClose)
			settledInline = true
		case errors.As(err, &noInputs):
			// Planned, and nothing passed: settled without a command, so its
			// successors run on what they have.
			s.settleNoInputs(ctx, stepRun, step.StepKey, noInputs)
			settledInline = true
		default:
			if reason, code, ok := noToolSkip(step, err); ok {
				// No tool runs the step (required or optional): skipped
				// with the reason, never failed and never silent; the
				// run goes on with the other steps and ends partial.
				stepRun.SkipWithCode(reason, code)
				if uerr := s.stepRunRepo.Update(ctx, stepRun); uerr != nil {
					s.logger.Error("failed to skip a step no tool runs", "step_key", step.StepKey, "error", uerr)
				}
				settledInline = true
				continue
			}
			s.logger.Error("failed to queue step", "step_key", logger.SanitizeValue(step.StepKey), "error", logger.SanitizeError(err))
			s.failQueuedStep(ctx, stepRun, step.StepKey, err)
			settledInline = true
		}
	}

	// A step settled here (no inputs, or a step that could not be queued)
	// can unblock or end the run: advance again. Each pass settles at
	// least one step, so this ends.
	if settledInline {
		return s.advanceRun(ctx, run, template)
	}
	return nil
}

// predecessorsOf returns the steps of the template that step depends on.
func predecessorsOf(template *scanworkflow.Workflow, step *scanworkflow.Step) []*scanworkflow.Step {
	if template == nil || len(step.DependsOn) == 0 {
		return nil
	}
	out := make([]*scanworkflow.Step, 0, len(step.DependsOn))
	for _, dep := range step.DependsOn {
		for _, t := range template.Steps {
			if t.StepKey == dep {
				out = append(out, t)
				break
			}
		}
	}
	return out
}

// queueStepForExecutionWithSettings creates a command with specific settings.
//
// preds are the steps it depends on: when they produce asset types its
// stage takes, its targets come from the hop router (hop_router.go) and the
// sentinel errors errStageDeferred, errStageAlreadyPlanned and
// *noInputsError tell the scheduler to wait, to leave it, or to settle it.
func (s *Service) queueStepForExecutionWithSettings(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step, stepRun *scanrun.StepRun, settings scanworkflow.Settings, preds []*scanworkflow.Step, o queueOpts) error {
	// The tenant's excluded addresses are read once for the step, not once
	// per chunk (scan/exclusion_memo.go).
	ctx = scanapp.WithExclusionMemo(ctx, run.TenantID)
	// The tool the step runs: its pinned tool, or the implementation of its
	// capability the planner picks (F1: a capability-only step used to
	// reach the sensor with no scanner). Every check below and the payload
	// read the resolved tool. The step runs with its config at the run's
	// depth (the depth's standard params merged over it), so the tool's
	// eligibility is decided on what it will receive.
	step = stepAtDepth(run, step)
	resolved, err := scanapp.ResolveStepTool(ctx, s.toolRepo, run.TenantID, step)
	if err != nil {
		return fmt.Errorf("step %s: %w", step.StepKey, err)
	}
	step = resolved.WithTool(resolved.WithDepthDefaults(step, RunDepth(run)))
	if err := checkStepIntensity(run, step, resolved); err != nil {
		return fmt.Errorf("step %s: %w", step.StepKey, err)
	}
	if err := checkStepDepth(run, resolved); err != nil {
		return fmt.Errorf("step %s: %w", step.StepKey, err)
	}
	// The step run records what it runs: the capability and the tool the
	// planner picked (written with the queued state below).
	stepRun.Tool = resolved.Name
	stepRun.Capability = resolved.Capability()
	s.logger.Info("queueing step for execution", "step_key", step.StepKey, "tool", step.Tool,
		"capability", stepRun.Capability, "pinned", resolved.Pinned, "sensor_preference", settings.SensorPreference)

	// Security validation: Last line of defense before sending to sensor
	if s.securityValidator != nil {
		result := s.securityValidator.ValidateStepConfig(ctx, run.TenantID, step.Tool, step.Capabilities, step.Config)
		if !result.Valid {
			s.logger.Error("SECURITY: step config validation failed at queue time",
				"run_id", run.ID.String(),
				"step_key", step.StepKey,
				"errors", result.Errors)
			return fmt.Errorf("security validation failed: %s", result.Errors[0].Message)
		}
	}

	// The step's tool is handed only the run's targets it can scan; a step
	// left with none fails here (INCOMPATIBLE_TARGETS), before any sensor
	// sees it.
	chained := s.hops != nil && resolved.HasStage && len(feedingPredecessors(run, resolved.Stage, preds, o.stream)) > 0
	// A step that runs although a dependency did not succeed (continue on
	// failure) may find no seed it can take: it then has nothing to do,
	// which is not a failure of its own.
	dependent := settings.ContinueOnFailedDependency && len(preds) > 0 && !chained
	stepTargets, err := s.filterStepSeeds(ctx, run, step, resolved, chained, dependent)
	if err != nil {
		return err
	}

	// Every target, typed in or from the inventory, goes only to a stage
	// that takes its kind: a network range never reaches HTTP probing or
	// templates.
	kindGated, kerr := gateStepKinds(resolved, stepTargets, run.Context, chained)
	if kerr != nil && findsNoHosts(resolved, kerr) {
		return &noInputsError{summary: "no address or range to probe"}
	}
	if kerr != nil && dependent {
		return &noInputsError{summary: "no dependency produced anything this step takes, and the scan's targets do not fit it"}
	}
	if kerr != nil {
		return fmt.Errorf("step %s: %w", step.StepKey, kerr)
	}
	stepTargets = collapseRegistrable(resolved, kindGated, run.Context)
	if stepTargets != nil && stepTargets.Refused > 0 {
		s.logger.Info("step targets of a kind the stage does not take were left out",
			"run_id", run.ID.String(), "step_key", logger.SanitizeValue(step.StepKey), "refused", stepTargets.Refused, "reason", logger.SanitizeValue(stepTargets.Reason))
	}

	// Subdomain discovery enumerates from the apex of a wildcard selector,
	// not from the known names the run expanded under it (RFC-068).
	stepTargets = scanapp.DiscoverySeeds(resolved.Name, stepTargets, run.Context)

	// Live hosts first: an active stage other than host discovery never
	// takes a range; its live hosts come from the host discovery step it
	// follows (RFC-088).
	before := chunkTargets(stepTargets, run.Context)
	stepTargets = scanapp.LivenessSeeds(run.Context, resolved, stepTargets)
	if stepTargets != nil && len(stepTargets.Targets) == 0 && len(before) > 0 && !chained {
		return fmt.Errorf("step %s: %w", step.StepKey, shared.NewDomainError(scanapp.CodeLivenessNeedsHostDiscovery,
			"This step scans hosts, the scan finds the live hosts of its address ranges first, and no Host discovery step comes before it. Add one before this step, or scan every address of the ranges.",
			shared.ErrValidation))
	}

	// Resolve before active: an active stage skips the names the platform's
	// freshest evidence says have not resolved for a week (RFC-088 A5).
	stepTargets, err = s.dropStaleSeeds(ctx, run, step, resolved, stepRun, stepTargets, chained)
	if err != nil {
		return err
	}

	// Before the plan: a chained step whose own targets are all excluded
	// sites still runs on what its predecessors find.
	kept, err := s.dropExcludedSites(ctx, run, step.StepKey, resolved, stepTargets)
	var none *noInputsError
	switch {
	case errors.As(err, &none) && chained:
		stepTargets = &scanapp.StepTargets{Targets: []string{}}
	case err != nil:
		return err
	default:
		stepTargets = kept
	}

	// Whether the step's jobs go to platform sensors decides whether
	// ownership confirmation applies to the targets the hop router gates.
	wantsPlatform := scanrun.ScanZoneFromContext(run.Context) == nil && s.stepUsesPlatform(ctx, run, step, settings.SensorPreference)
	hopPlacement := attribution.PlacementTenant
	if wantsPlatform {
		hopPlacement = attribution.PlacementPlatform
	} else if err := s.checkStepSensors(ctx, run, step, resolved.Name); err != nil {
		return err
	}
	planned, err := s.planStage(attribution.WithPlacement(ctx, hopPlacement), run, step, resolved, preds, stepTargets, settings.DeltaGating, o.stream)
	if err != nil {
		return fmt.Errorf("step %s: %w", step.StepKey, err)
	}
	stepTargets = planned

	return s.dispatchStep(ctx, run, step, resolved, stepRun, stepTargets, wantsPlatform, o.splitForStream)
}

// dispatchStep creates the commands of a step for its planned targets and
// marks a pending step queued. A step's first planning and every later wave
// of a streamed step (stream.go) dispatch through it, so both get the same
// placement, chunking, host keys, claim-time gate and deadline admission.
// splitForStream cuts the step into smaller chunks because a successor
// streams from it (streamChunkSize). A deadline too close returns
// *deadlineTooCloseError with the targets and creates nothing.
func (s *Service) dispatchStep(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step, resolved scanapp.StepTool,
	stepRun *scanrun.StepRun, stepTargets *scanapp.StepTargets, wantsPlatform, splitForStream bool,
) error {
	ctx = scanapp.WithExclusionMemo(ctx, run.TenantID)
	stepTargets, err := s.dropExcludedSites(ctx, run, step.StepKey, resolved, stepTargets)
	if err != nil {
		return err
	}
	// A path discovery step keeps the origins the shared gate lets through.
	stepTargets, err = s.admitPathDiscovery(ctx, run, step, stepTargets, run.Context)
	if err != nil {
		return err
	}
	// Where the step's commands may run. No command is pinned to one
	// sensor (research/49 W27): a zone-routed run's commands are stamped
	// with the zone, the others go to the platform queue or to any tenant
	// sensor that has the tool; the claim predicates (zone, tool, grant,
	// refusals, freeze) decide who takes each one.
	zoneID := scanrun.ScanZoneFromContext(run.Context)
	usePlatform := false
	if zoneID == nil {
		usePlatform = wantsPlatform &&
			s.stepTargetsMayGoShared(ctx, run, step, chunkTargets(stepTargets, run.Context))
	}
	// Kept from the shared sensors: the organization's own must be able to
	// take it. A later wave of a queued step is not judged again.
	if wantsPlatform && !usePlatform && stepRun.IsPending() {
		if err := s.checkStepSensors(ctx, run, step, resolved.Name); err != nil {
			return err
		}
	}

	// A large step is cut into chunks of the capability's size, so every
	// eligible sensor takes a share; the step settles with its last chunk
	// (checkStepBatches). A step that fits one chunk stays one command.
	aliases := s.hostAliases(ctx, run.TenantID, resolved, stepTargets)
	var chunks []*scanapp.StepTargets
	for _, part := range splitNoRedirect(stepTargets) {
		chunks = append(chunks, stepChunksSized(resolved, part, aliases, splitForStream)...)
	}
	// Admission: a step is not started when its run's deadline would cut it
	// before it can do anything useful; its targets roll over instead.
	if tooClose := deadlineTooClose(run, resolved.Name, time.Now()); tooClose != nil {
		for _, chunk := range chunks {
			tooClose.targets = append(tooClose.targets, chunkTargets(chunk, run.Context)...)
		}
		return tooClose
	}
	// Every chunk's command is built first, then all of them are stored in
	// one transaction with the step's queued state (storeStepCommands): a
	// failure leaves none of them.
	cmds := make([]*command.Command, 0, len(chunks))
	for _, chunk := range chunks {
		cmd, err := s.stepCommand(ctx, run, step, resolved, stepRun, chunk)
		if err != nil {
			return err
		}
		// An active stage holds its hosts while a sensor runs the chunk,
		// so no other sensor hits them at the same time; the sensor admits
		// the chunk under the same keys (host_keys).
		cmd.HostKeys = chunkHostKeys(resolved.Stage, resolved.HasStage, chunkTargets(chunk, run.Context))
		if resolved.HasStage {
			if cmd.Payload, err = withHostKeys(cmd.Payload, cmd.HostKeys); err != nil {
				return err
			}
		}
		// What the step's targets were gated with: the claim gates them
		// again with it (claim-time scope re-check).
		cmd.DispatchGate = stepDispatchGate(run, resolved)
		if zoneID != nil {
			cmd.SetScanZone(*zoneID)
		} else if usePlatform {
			if err := cmd.SetPlatformJob(s.calculateScanRunInitialPriority(cmd.Priority)); err != nil {
				return err
			}
		}
		cmds = append(cmds, cmd)
	}
	// A later wave of a streamed step is queued already: its step run is
	// left as it is.
	queue := len(cmds) > 0 && stepRun.IsPending()
	if err := s.storeStepCommands(ctx, run.TenantID, stepRun, cmds, queue); err != nil {
		return err
	}
	if s.sharedUse != nil {
		for i, chunk := range chunks {
			if cmds[i].IsPlatformJob {
				s.sharedUse.ObserveSharedTargets(ctx, run.TenantID, chunkTargets(chunk, run.Context))
			}
		}
	}
	s.logger.Info("step queued", "step_key", step.StepKey, "commands", len(cmds),
		"zone_routed", zoneID != nil, "platform", usePlatform)
	if queue {
		s.recordEffectiveConfig(ctx, run, step, resolved, stepRun, cmds[0])
	}
	return nil
}

// filterStepSeeds is the run's targets the step's tool can scan (nil when
// the target gate does not filter). A chained step may be left with none
// (its predecessors feed it); a step that runs although a dependency failed
// then has no inputs; any other step without a target fails.
func (s *Service) filterStepSeeds(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step, resolved scanapp.StepTool,
	chained, dependent bool,
) (*scanapp.StepTargets, error) {
	f, ok := s.targetGate.(StepTargetFilter)
	if !ok {
		return nil, nil
	}
	st, ferr := f.FilterStepTargets(ctx, run.TenantID, step.Tool, run.Context)
	if ferr != nil && findsNoHosts(resolved, ferr) {
		return nil, &noInputsError{summary: "no address or range to probe"}
	}
	if ferr != nil {
		var de *shared.DomainError
		if !errors.As(ferr, &de) || (de.Code != "INCOMPATIBLE_TARGETS" && de.Code != scanapp.CodeStepTargetsRefused) {
			return nil, fmt.Errorf("step %s: %w", step.StepKey, ferr)
		}
		if dependent {
			return nil, &noInputsError{summary: "no dependency produced anything this step takes, and the scan's targets do not fit it"}
		}
		if !chained {
			return nil, fmt.Errorf("step %s: %w", step.StepKey, ferr)
		}
		// A chained step may take no seed: its targets come from
		// what its predecessors found (the hop gate checks those at
		// the step's tier).
		st = &scanapp.StepTargets{Targets: []string{}}
	}
	if st != nil && st.Refused > 0 {
		s.logger.Info("step targets the tool cannot scan were left out",
			"run_id", run.ID.String(), "step_key", logger.SanitizeValue(step.StepKey), "refused", st.Refused, "reason", logger.SanitizeValue(st.Reason))
	}
	return st, nil
}

// dropStaleSeeds leaves out of an active step the names without recent
// resolution evidence. A step left with nothing (and no predecessor to feed
// it) has no inputs.
//
// A name the platform knows does not resolve (the not_resolving state) is
// always left out, whatever the scan's include-unresolved option says: that
// option lets a name without evidence through, never one known to be dead.
// The step run records how many such names it left out
// (StepOutputNotResolvingSkipped), for the run map.
func (s *Service) dropStaleSeeds(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step, resolved scanapp.StepTool,
	stepRun *scanrun.StepRun, stepTargets *scanapp.StepTargets, chained bool,
) (*scanapp.StepTargets, error) {
	f, ok := s.targetGate.(StaleNameFilter)
	if !ok || !activeStep(resolved) {
		return stepTargets, nil
	}
	seeds := chunkTargets(stepTargets, run.Context)
	var (
		kept, stale []string
		gone        int
		serr        error
	)
	if c, ok := s.targetGate.(StaleNameCounter); ok {
		kept, stale, gone, serr = c.DropStaleNamesCounted(ctx, run.TenantID, seeds)
	} else {
		kept, stale, serr = f.DropStaleNames(ctx, run.TenantID, seeds)
	}
	if serr != nil {
		return nil, fmt.Errorf("step %s: %w", step.StepKey, serr)
	}
	if len(stale) == 0 {
		return stepTargets, nil
	}
	if gone > 0 && stepRun != nil {
		if stepRun.Output == nil {
			stepRun.Output = map[string]any{}
		}
		stepRun.Output[StepOutputNotResolvingSkipped] = gone
	}
	out := &scanapp.StepTargets{Targets: kept, Refused: len(stale), Reason: scanapp.ReasonNotResolving}
	if stepTargets != nil {
		out.Refused += stepTargets.Refused
		if stepTargets.Reason != "" {
			out.Reason = stepTargets.Reason + "; " + out.Reason
		}
	}
	s.logger.Info("step names without recent resolution evidence were left out",
		"run_id", run.ID.String(), "step_key", step.StepKey, "skipped", len(stale))
	if len(kept) == 0 && !chained {
		return nil, &noInputsError{summary: fmt.Sprintf("%d name(s) %s", len(stale), scanapp.ReasonNotResolving)}
	}
	return out, nil
}

// findsNoHosts reports whether err says a host discovery step has no
// address or range to probe: the step is settled without a command (a run of
// names only), so the steps after it run on their own targets.
func findsNoHosts(resolved scanapp.StepTool, err error) bool {
	var de *shared.DomainError
	return resolved.HasStage && resolved.Stage.Key == stage.DiscoverHosts &&
		errors.As(err, &de) && de.Code == "INCOMPATIBLE_TARGETS"
}

// StaleNameCounter is a StaleNameFilter that also counts the names left out
// because the platform knows they do not resolve (*scan.Service).
type StaleNameCounter interface {
	DropStaleNamesCounted(ctx context.Context, tenantID shared.ID, targets []string) (kept, stale []string, notResolving int, err error)
}

// StaleNameFilter drops the names without recent resolution evidence
// (*scan.Service).
type StaleNameFilter interface {
	DropStaleNames(ctx context.Context, tenantID shared.ID, targets []string) (kept, stale []string, err error)
}

// activeStep reports whether a step sends traffic to its targets: an
// active catalog stage, or a tool the catalog does not know as passive.
func activeStep(resolved scanapp.StepTool) bool {
	if resolved.HasStage {
		return !resolved.Stage.Tier.Passive()
	}
	return !stage.PassiveTool(resolved.Name)
}

// stepDispatchGate is the gate record of a step's commands: the run
// actor's act scope (seeds and chained hops are both checked against it),
// the stage's tier and passive flag (a chained hop is gated at the stage's
// tier; seeds at the tool's, never lower), or the tool's tier for a step
// outside the stage catalog.
func stepDispatchGate(run *scanrun.Run, resolved scanapp.StepTool) *command.DispatchGate {
	g := &command.DispatchGate{Tier: int(scanapp.ProbeTier(resolved.Name)), ActScope: true,
		Intensity: string(scanapp.RunIntensity(run)), ZonePinned: scanapp.RunZonePinned(run)}
	if resolved.HasStage {
		g.Tier = int(resolved.Stage.Tier)
		g.Passive = resolved.Stage.Tier.Passive()
	}
	// A platform policy's run acts with its explicit system authority and
	// has no actor.
	if policy := scanapp.RunSystemPolicy(run); policy != "" {
		g.SystemPolicy = policy
		return g
	}
	if actor := runActor(run); actor != nil {
		g.Actor = actor.String()
	}
	return g
}

// stepChunks cuts a step's targets into the chunks its commands carry:
// for a tool that takes a target list (stage.ChunkSizeFor), as many chunks
// as the capability's chunk size needs, else one chunk with every target.
// An active capability with an address budget (stage.ChunkAddressBudget)
// also keeps a chunk's addresses within the budget: a range weighs its
// address count, any other target 1, so a /16 port scan is many chunks that
// every eligible sensor shares, not one. Chunks are cut from whole hosts
// (host_chunks.go): two chunks of a step never hold the same host. aliases
// maps a name to the addresses it is known to resolve to (one host with
// them); nil keys hosts by their targets alone. A step with no explicit
// target list is one chunk (nil targets).
func stepChunks(resolved scanapp.StepTool, st *scanapp.StepTargets, aliases map[string][]string) []*scanapp.StepTargets {
	return stepChunksSized(resolved, st, aliases, false)
}

// stepChunksSized is stepChunks; with splitForStream the chunk size is cut
// so a successor that streams from the step gets its first results early
// (streamChunkSize).
func stepChunksSized(resolved scanapp.StepTool, st *scanapp.StepTargets, aliases map[string][]string, splitForStream bool) []*scanapp.StepTargets {
	size, budget := 0, 0
	if resolved.HasStage {
		size = resolved.Stage.ChunkSizeFor(resolved.Name)
		if size > 0 {
			budget = resolved.Stage.ChunkAddressBudget()
		}
	}
	if st == nil || size <= 0 {
		return []*scanapp.StepTargets{st}
	}
	if splitForStream {
		size = streamChunkSize(size, len(st.Targets))
	}
	weights := make([]uint64, len(st.Targets))
	var total uint64
	for i, t := range st.Targets {
		weights[i] = targetWeight(t, budget > 0)
		total = addSat(total, weights[i])
	}
	if len(st.Targets) <= size && (budget <= 0 || total <= uint64(budget)) {
		return []*scanapp.StepTargets{st}
	}
	return packChunks(st, hostGroups(st.Targets, aliases), weights, size, budget)
}

// addSat adds without wrapping.
func addSat(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

// targetWeight is what one target counts against a chunk's address budget:
// a range its address count (saturated), anything else 1.
func targetWeight(t string, weighRanges bool) uint64 {
	if !weighRanges {
		return 1
	}
	r, ok := ipset.Parse(strings.TrimSpace(t))
	if !ok || r.Lo == r.Hi || !strings.ContainsAny(t, "/-") {
		return 1
	}
	n, _ := r.Size()
	return n
}

// stepCommand builds one command of a step for the given chunk of its
// targets, after the payload passed the security validator. Its web scope
// is attached when the command is stored (command.CreateGuard).
func (s *Service) stepCommand(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step, resolved scanapp.StepTool, stepRun *scanrun.StepRun,
	chunk *scanapp.StepTargets,
) (*command.Command, error) {
	payload, err := resolved.CommandPayload(run, step, stepRun.ID.String(), chunk)
	if err != nil {
		return nil, fmt.Errorf("step %s: %w", step.StepKey, err)
	}
	// The exclusions that touch the chunk's ranges travel with it: the
	// sensor cuts its ranges around them again (RFC-088).
	if src, ok := s.targetGate.(JobExclusionSource); ok {
		excl, err := src.JobExclusions(ctx, run.TenantID, chunkTargets(chunk, run.Context))
		if errors.Is(err, scope.ErrDerivedUnavailable) {
			return nil, fmt.Errorf("step %s: %w: %w", step.StepKey, errStageScopeWait, err)
		}
		if err != nil {
			return nil, fmt.Errorf("step %s: %w", step.StepKey, err)
		}
		if len(excl) > 0 {
			payload[scanapp.PayloadKeyExclusions] = excl
		}
	}

	// Final payload validation before sending to sensor
	if s.securityValidator != nil {
		result := s.securityValidator.ValidateCommandPayload(ctx, run.TenantID, payload)
		if !result.Valid {
			s.logger.Error("SECURITY: command payload validation failed",
				"run_id", run.ID.String(),
				"step_key", step.StepKey,
				"errors", result.Errors)
			return nil, fmt.Errorf("security validation failed: %s", result.Errors[0].Message)
		}
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	cmd, err := command.NewCommand(run.TenantID, command.CommandTypeScan, scanapp.CommandPriorityOf(run), payloadBytes)
	if err != nil {
		return nil, err
	}
	// The command names its step run, so the reports bound to it are
	// attributed to the step (scan provenance, chained outputs) and the
	// step settles with its last command.
	cmd.SetStepRunID(stepRun.ID)
	return cmd, nil
}

// routeToPlatform decides whether a step's commands go to the platform
// queue (true) or to the tenant's own sensors (false). It never picks a
// sensor: any tenant sensor that has the tool may claim the command.
func (s *Service) routeToPlatform(ctx context.Context, tenantID shared.ID, tool string, pref scanworkflow.SensorPreference) bool {
	switch pref {
	case scanworkflow.SensorPreferenceTenant:
		return false
	case scanworkflow.SensorPreferencePlatform:
		if s.sensorSelector != nil {
			if canUse, _ := s.sensorSelector.CanUsePlatformSensors(ctx, tenantID); canUse {
				return true
			}
		}
		// Platform not available: fall back to the tenant's sensors.
	}
	// Auto: the selector prefers the tenant's sensors and goes to the
	// platform when none of them has the tool.
	if s.sensorSelector != nil {
		result, err := s.sensorSelector.SelectSensor(ctx, SelectSensorRequest{
			TenantID:     tenantID,
			Capabilities: []string{tool},
			Tool:         tool,
			Mode:         SelectTenantFirst,
			AllowQueue:   true,
		})
		if err == nil && result != nil && result.IsPlatform {
			return true
		}
	}
	return false
}

// stepUsesPlatform reports whether a step of run goes to platform sensors.
// A run started from a scan carries the scan's trigger-time decision
// (sensor_routing), made with the platform checks; it wins over the
// workflow's own preference. A run with no decision (started from a
// workflow directly) follows the workflow's preference.
func (s *Service) stepUsesPlatform(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step, pref scanworkflow.SensorPreference) bool {
	switch scanrun.SensorRoutingFromContext(run.Context) {
	case scanrun.SensorRoutingTenant:
		return false
	case scanrun.SensorRoutingPlatform:
		return true
	case scanrun.SensorRoutingAuto:
		return s.routeToPlatform(ctx, run.TenantID, step.Tool, scanworkflow.SensorPreferenceAuto)
	}
	// A scan that runs on the tenant's own sensors only
	// (scans.run_on_tenant_runner, carried in the run context) never goes
	// to platform sensors, whatever the template says.
	if tenantRunnerOnly(run.Context) {
		pref = scanworkflow.SensorPreferenceTenant
	}
	return s.routeToPlatform(ctx, run.TenantID, step.Tool, pref)
}

// PlatformTargetChecker is the shared-sensor target check of the scan
// trigger (*scan.Service): nil only when every target may go to shared
// platform sensors (no asset group, nothing internal, proven where the
// operator requires proof, no bug-bounty program target).
type PlatformTargetChecker interface {
	PlatformTargetRefusal(ctx context.Context, tenantID shared.ID, targets []string, assetGroup bool) error
}

// stepTargetsMayGoShared applies the trigger's shared-sensor target check
// to the targets a step is about to be queued with. It runs for every step
// that would go to shared sensors, whatever decided that: a run started
// from a workflow directly never had a trigger decision, and a step of any
// run may carry targets its predecessors found after the trigger checked
// the seeds. A refusal, a failed lookup or a target gate without the check
// keeps the step on the tenant's own sensors (fail closed).
func (s *Service) stepTargetsMayGoShared(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step, targets []string) bool {
	checker, ok := s.targetGate.(PlatformTargetChecker)
	if !ok || checker == nil {
		s.logger.Warn("no shared-sensor target check; step kept on tenant sensors",
			"run_id", run.ID.String(), "step_key", step.StepKey)
		return false
	}
	if err := checker.PlatformTargetRefusal(ctx, run.TenantID, targets, runHasAssetGroup(run.Context)); err != nil {
		s.logger.Info("step targets may not go to shared sensors; step kept on tenant sensors",
			"run_id", run.ID.String(), "step_key", step.StepKey, "reason", err.Error())
		return false
	}
	return true
}

// runHasAssetGroup reports whether a run was started on an asset group (the
// trigger records the scan's group, the zero id when there is none).
func runHasAssetGroup(runContext map[string]any) bool {
	raw, _ := runContext["asset_group_id"].(string)
	if raw == "" {
		return false
	}
	id, err := shared.IDFromString(raw)
	return err != nil || !id.IsZero()
}

// calculateScanRunInitialPriority calculates the initial queue priority for platform jobs.
func (s *Service) calculateScanRunInitialPriority(cmdPriority command.CommandPriority) int {
	switch cmdPriority {
	case command.CommandPriorityCritical:
		return 100
	case command.CommandPriorityHigh:
		return 75
	case command.CommandPriorityNormal:
		return 50
	case command.CommandPriorityLow:
		return 25
	default:
		return 50
	}
}

// refreshStepRuns reloads the run's step runs from the database. Two final
// steps of a workflow can finish at the same moment: each handler loaded the
// run before the other's step was saved, saw the other step still running,
// and neither finished the run, which then hung until the run timeout. Every
// step write is committed before this read, so the later of two concurrent
// handlers always sees both steps done (and finishRun lets only one of them
// record the outcome).
func (s *Service) refreshStepRuns(ctx context.Context, run *scanrun.Run) {
	fresh, err := s.stepRunRepo.GetByScanRunID(ctx, run.ID)
	if err != nil {
		s.logger.Error("failed to reload step runs; settling from the loaded copy",
			"run_id", run.ID.String(), "error", err)
		return
	}
	run.StepRuns = fresh
}

// skipBlockedSteps skips every pending step whose dependency finished without
// succeeding, transitively, so a failed step does not leave its dependents
// pending forever (the run could then never complete).
//
// A workflow with continue-on-failure skips nothing here: its steps run on
// what their other dependencies produced.
func (s *Service) skipBlockedSteps(ctx context.Context, run *scanrun.Run, template *scanworkflow.Workflow) {
	if template.Settings.ContinueOnFailedDependency {
		return
	}
	for changed := true; changed; {
		changed = false
		for _, step := range template.Steps {
			sr := run.GetStepRun(step.StepKey)
			if sr != nil && (sr.IsQueued() || sr.IsRunning()) {
				// A step that streamed from a source that then failed stops
				// (stream.go): it never runs on its seeds alone.
				if dep := step.BlockedByDependency(run); dep != "" && s.stopStreamOfFailedSource(ctx, run, sr, dep) {
					changed = true
				}
				continue
			}
			if sr == nil || !sr.IsPending() {
				continue
			}
			dep := step.BlockedByDependency(run)
			if dep == "" {
				continue
			}
			if d := run.GetStepRun(dep); d != nil && d.Status == scanrun.StepRunStatusSkipped {
				// The step it needs was skipped (no tool or sensor runs
				// it, its condition, depth or intensity): nothing to
				// work on.
				sr.SkipWithCode(fmt.Sprintf("skipped: it needs the results of step %q, which was skipped", dep), scanrun.FailureDependencySkipped)
			} else {
				sr.Skip(fmt.Sprintf("dependency %q did not succeed", dep))
			}
			if err := s.stepRunRepo.Update(ctx, sr); err != nil {
				s.logger.Error("failed to skip blocked step", "step_key", step.StepKey, "error", err)
			}
			changed = true
		}
	}
}

// recordScanRun refreshes the run summary of the scan that spawned a run that
// just finished (the summary is recomputed from the runs, so status is only
// logged). No-op for workflow runs with no ScanID or when no recorder is
// wired; best-effort, since the run itself is already recorded and a
// scan-summary write must not fail the completion.
func (s *Service) recordScanRun(ctx context.Context, run *scanrun.Run, status string) {
	if s.scanRunRecorder == nil || run == nil || run.ScanID == nil {
		return
	}
	if err := s.scanRunRecorder.RefreshRunSummary(ctx, run.TenantID, *run.ScanID); err != nil {
		s.logger.Warn("failed to record run outcome on scan",
			"scan_id", run.ScanID.String(), "run_id", run.ID.String(), "status", status, "error", err)
	}
}

// finishRun moves the run to a terminal status. It reports whether THIS call
// made the transition: the repository refuses to move a run that already
// finished, so when two callers race (parallel final steps, a completion
// against a cancel or the timeout reaper) exactly one of them records the
// outcome on the scan, in metrics and in the audit log.
//
// A run that settles completed, partial or failed is handed to the
// run-settled callback (the `scan_completed` automation trigger, which
// filters on the outcome), with findings as its finding count.
func (s *Service) finishRun(ctx context.Context, run *scanrun.Run, status scanrun.RunStatus, message string, findings int) bool {
	err := s.runRepo.UpdateStatus(ctx, run.TenantID, run.ID, status, message)
	if errors.Is(err, scanrun.ErrRunAlreadyFinished) {
		s.logger.Info("run already finished; not recording it again",
			"run_id", run.ID.String(), "status", string(status))
		return false
	}
	if err != nil {
		s.logger.Error("failed to update run status", "run_id", run.ID.String(), "status", string(status), "error", err)
		return false
	}
	metrics.ScanRunsInProgress.WithLabelValues().Dec()
	metrics.ScanRunsTotal.WithLabelValues(string(status)).Inc()
	run.Status = status
	run.TotalFindings = findings
	if run.ParentRunID != nil {
		// A zone child: its parent is the scan's run (zone_split.go).
		s.settleSplitParent(ctx, run)
		return true
	}
	s.recordScanRun(ctx, run, string(status))
	if s.runCompleted != nil {
		s.runCompleted(ctx, run)
	}
	return true
}

// OnStepStarted is called when a sensor starts the command of a step. The
// step run becomes running, with started_at and the sensor, so a run shows
// which step is executing and how long each step took. Before this nothing
// called it: a step went from queued straight to completed and its
// started_at stayed empty.
func (s *Service) OnStepStarted(ctx context.Context, tenantID shared.ID, runID, stepKey string, sensorID, commandID shared.ID) error {
	rid, err := shared.IDFromString(runID)
	if err != nil {
		return err
	}
	// The run id comes from the command payload: bind it to the command's
	// tenant before touching a step run.
	if run, err := s.runRepo.GetByTenantAndID(ctx, tenantID, rid); err != nil {
		return err
	} else if run == nil {
		return shared.ErrNotFound
	}
	stepRun, err := s.stepRunRepo.GetByStepKey(ctx, rid, stepKey)
	if err != nil {
		return err
	}
	if stepRun == nil {
		return nil
	}
	if err := s.stepRunRepo.AssignSensor(ctx, stepRun.ID, sensorID, commandID); err != nil {
		return err
	}
	s.notifyRunByID(ctx, rid)
	return nil
}

// stepResultRun loads the run a step result names. The run id is read from
// the command payload, so the run must belong to the command's tenant: a
// command of one organization can never settle, fail or advance a step of
// another organization's run (a foreign run is not found).
func (s *Service) stepResultRun(ctx context.Context, tenantID, runID shared.ID) (*scanrun.Run, error) {
	run, err := s.runRepo.GetWithStepRuns(ctx, runID)
	if err != nil {
		return nil, err
	}
	if run == nil || tenantID.IsZero() || run.TenantID != tenantID {
		s.logger.Warn("step result refused: the run belongs to another tenant or none",
			"run_id", runID.String(), "tenant_id", tenantID.String())
		return nil, shared.ErrNotFound
	}
	return run, nil
}

// OnStepCompleted is called when a sensor reports step completion.
// This triggers scheduling of dependent steps.
func (s *Service) OnStepCompleted(ctx context.Context, tenantID shared.ID, runID, stepKey string, findingsCount int, output map[string]any) error {
	return s.OnStepCompletedPartial(ctx, tenantID, runID, stepKey, findingsCount, output, Partial{})
}

// Partial says why a completed command covered less than it was given.
type Partial struct {
	// Skipped targets its sensor's local policy removed (refused, or a
	// name that did not resolve); SkippedSummary is the step message.
	Skipped        int
	SkippedSummary string
	// Unresolvable is how many of the skipped targets are names that no
	// longer resolve (informational: a fact about the names).
	Unresolvable int
	// Gaps are hosts the sensor could not fully cover (its per-host rate
	// controller gave them up, they pushed back at the lowest rate, or
	// blocked the scan; RFC-074); GapSummary is the step message.
	Gaps       int
	GapSummary string
	// GapList are the hosts and reasons of a single command's gaps
	// (cleaned, at most scanrun.MaxTaskCoverageGaps); a batched step keeps
	// them on its tasks and records only the count.
	GapList []scanrun.CoverageGap
	// Unreached targets the sensor could not reach (no route, refused by a
	// filter, timeout, name not resolving; RFC-089); UnreachedSummary is
	// the step message.
	Unreached        int
	UnreachedSummary string
	// Tried is how many targets the sensor tried to reach (0: it reported
	// no reach summary). AllUnreached says it reached none of them;
	// UnreachableMessage is then the step's failure message.
	Tried              int
	AllUnreached       bool
	UnreachableMessage string
	// Unfinished are the command's targets its result left unfinished (a
	// connector scan that stopped part-way: its targets are not split into
	// follow-ups). They are recorded on the run, so the next scheduled run
	// plans them first and coverage never reads them as covered.
	Unfinished []string
	// Sensor is what the sensor reported it ran with (untrusted, bounded);
	// recorded on the step run for display only.
	Sensor scanrun.SensorSettings
}

// incomplete reports whether the command left work unfinished: hosts the
// sensor could not fully cover, or targets its result left unfinished. Only
// that makes a step (and the run) partial. A target the sensor skipped by its
// local policy, or could not reach, is a fact about the target, not lost work:
// the step completes and the counts are recorded (notes).
func (p Partial) incomplete() bool {
	return p.Gaps > 0 || len(p.Unfinished) > 0
}

// failsStep reports whether the command reached none of the targets it tried
// and found nothing: with more than one target the sensor may be cut off, so
// the step fails as unreachable. A single target that did not answer is an
// ordinary result (completed, one unreachable).
func (p Partial) failsStep(findings int) bool {
	return p.AllUnreached && findings == 0 && p.Tried > 1
}

// Step output keys recording the targets a completed step did not scan.
const (
	// StepOutputUnreachable counts the targets the sensor could not reach.
	StepOutputUnreachable = "unreachable_target_count"
	// StepOutputSkipped counts the targets the sensor's local policy skipped.
	StepOutputSkipped = "skipped_target_count"
	// StepOutputNoLongerResolve counts the skipped targets that are names
	// that no longer resolve (a part of StepOutputSkipped).
	StepOutputNoLongerResolve = "no_longer_resolve_count"
	// StepOutputNotResolvingSkipped counts the names an active step left
	// out because the platform knows they do not resolve (not_resolving),
	// recorded when the step is queued.
	StepOutputNotResolvingSkipped = "not_resolving_skipped_count"
	// StepOutputCoverageGapCount counts the hosts not fully covered, and
	// StepOutputCoverageGaps lists them as {host, reason, edge, vendor} (single-command
	// steps; a batched step's tasks hold the lists).
	StepOutputCoverageGapCount = "coverage_gap_count"
	StepOutputCoverageGaps     = "coverage_gaps"
	// StepOutputUnfinished counts the targets the step left unfinished.
	StepOutputUnfinished = "unfinished_target_count"
	// stepOutputUnreachableNote / stepOutputSkippedNote carry the summaries.
	stepOutputUnreachableNote = "unreachable_summary"
	stepOutputSkippedNote     = "skipped_summary"
)

// withNotes returns output with the step's outcome added: the skipped,
// unreachable and unfinished counts, the coverage-gap count and the hosts
// with their reasons. The console words them from these structured values;
// the summaries stay for API clients. output itself is not changed.
func (p Partial) withNotes(output map[string]any) map[string]any {
	if p.Skipped == 0 && p.Unreached == 0 && p.Gaps == 0 && len(p.Unfinished) == 0 {
		return output
	}
	out := make(map[string]any)
	maps.Copy(out, output)
	if p.Unreached > 0 {
		out[StepOutputUnreachable] = p.Unreached
		if p.UnreachedSummary != "" {
			out[stepOutputUnreachableNote] = p.UnreachedSummary
		}
	}
	if p.Skipped > 0 {
		out[StepOutputSkipped] = p.Skipped
		if p.Unresolvable > 0 {
			out[StepOutputNoLongerResolve] = min(p.Unresolvable, p.Skipped)
		}
		if p.SkippedSummary != "" {
			out[stepOutputSkippedNote] = p.SkippedSummary
		}
	}
	if p.Gaps > 0 {
		out[StepOutputCoverageGapCount] = p.Gaps
		if len(p.GapList) > 0 {
			list := make([]map[string]string, 0, len(p.GapList))
			for _, g := range p.GapList {
				e := map[string]string{"host": g.Host, "reason": g.Reason}
				if g.Cause != "" {
					e["cause"] = g.Cause
				}
				if g.Cert != "" {
					e["cert"] = g.Cert
				}
				if g.Edge != "" {
					e["edge"] = g.Edge
				}
				if g.Vendor != "" {
					e["vendor"] = g.Vendor
				}
				list = append(list, e)
			}
			out[StepOutputCoverageGaps] = list
		}
	}
	if n := len(p.Unfinished); n > 0 {
		out[StepOutputUnfinished] = n
	}
	return out
}

// message and code of a partial step: the targets it left unfinished and the
// coverage gaps, with their summaries.
func (p Partial) message() (string, string) {
	var parts []string
	unfinished := ""
	if n := len(p.Unfinished); n > 0 {
		unfinished = fmt.Sprintf("%d target(s) not finished", n)
	}
	for _, m := range []string{p.GapSummary, unfinished} {
		if m != "" {
			parts = append(parts, m)
		}
	}
	return strings.Join(parts, "; "), scanrun.ErrCodeCoverageGaps
}

// OnStepCompletedPartial is OnStepCompleted for a command that completed
// on less than it was given: targets its sensor's local policy skipped, or
// hosts it could not fully cover. The step ends partial with the summary as
// its message (the results are kept), and so does the run; a skipped
// target is not retried, since the sensor would refuse it again, and a
// host with a gap is never read as "no findings". A task that reached
// none of its targets and found nothing fails the step with
// TARGET_UNREACHABLE: unreachable is not "nothing found".
func (s *Service) OnStepCompletedPartial(ctx context.Context, tenantID shared.ID, runID, stepKey string, findingsCount int, output map[string]any, p Partial) error {
	rid, err := shared.IDFromString(runID)
	if err != nil {
		return err
	}
	// The run id is parsed and the step key cleaned: both come from the
	// sensor's command result.
	s.logger.Info("step completed", "run_id", logger.SanitizeValue(rid.String()), "step_key", logger.SanitizeValue(stepKey),
		"findings", findingsCount, "skipped_targets", p.Skipped, "coverage_gaps", p.Gaps)

	// Get the run with step runs
	run, err := s.stepResultRun(ctx, tenantID, rid)
	if err != nil {
		return err
	}

	// A run that already reached a terminal state (canceled by the user, reaped
	// as a timeout, failed) stays there. Without this a sensor that kept
	// working after a cancel flipped the canceled run to "completed" and the
	// scan counted it as a successful run.
	if run.IsComplete() {
		s.logger.Info("ignoring step result for a run that already finished",
			"run_id", runID, "step_key", stepKey, "run_status", string(run.Status))
		return nil
	}

	// Update step run status
	stepRun := run.GetStepRun(stepKey)
	if s.stepAlreadyFinished(run, stepRun, "completed") {
		return nil
	}
	if stepRun != nil && !p.Sensor.IsZero() {
		if rec, ok := s.stepRunRepo.(scanrun.StepRunConfigRecorder); ok {
			if err := rec.SetSensorSettings(ctx, run.TenantID, stepRun.ID, p.Sensor); err != nil {
				s.logger.Warn("failed to record the sensor's settings", "step_key", logger.SanitizeValue(stepKey), "error", err)
			}
		}
	}

	// A zone-routed scan runs one command per batch under this step: the step
	// finishes with the last batch. If every batch failed the step fails; if
	// some failed and others completed it ends partial with the results it
	// has (RFC-046 D5).
	if b := s.checkStepBatches(ctx, run, stepRun); b.batched {
		if len(p.Unfinished) > 0 {
			// The batches' outcome below carries counts only: record this
			// command's unfinished targets now.
			s.recordUnfinished(ctx, run, stepKey, p.Unfinished)
			p.Unfinished = nil
		}
		if b.wait {
			// A finished task of a step a successor streams from: hand its
			// results on now (stream.go).
			s.streamAfterTask(ctx, run, stepKey)
			return nil
		}
		if b.failed > 0 {
			return s.settleBatchedStep(ctx, run, stepRun, b)
		}
		findingsCount = b.findings
		p = b.partial()
	}

	if len(p.Unfinished) > 0 {
		if rec, ok := s.runRepo.(scanrun.UnfinishedTargetRecorder); ok {
			if err := rec.AddUnfinishedTargets(ctx, run.TenantID, run.ID, p.Unfinished); err != nil {
				s.logger.Error("failed to record unfinished targets", "run_id", run.ID.String(), "error", err)
			}
		}
	}
	if stepRun != nil && p.failsStep(findingsCount) {
		return s.failStep(ctx, run, stepRun, p.UnreachableMessage, scanrun.FailureTargetUnreachable)
	}
	if stepRun != nil && p.incomplete() {
		msg, code := p.message()
		stepRun.Partial(findingsCount, msg, code)
		stepRun.Output = p.withNotes(stepRun.Output)
		if err := s.stepRunRepo.Update(ctx, stepRun); err != nil {
			s.logger.Error("failed to record partial step run", "step_key", stepKey, "error", err)
		}
		metrics.StepRunsTotal.WithLabelValues(stepKey, "partial").Inc()
	} else if stepRun != nil {
		stepRun.Complete(findingsCount, p.withNotes(output))
		// FIXED: Don't silently suppress errors - log them instead
		if err := s.stepRunRepo.Update(ctx, stepRun); err != nil {
			s.logger.Error("failed to update step run status", "step_key", stepKey, "error", err)
		}
		// Record step metric
		metrics.StepRunsTotal.WithLabelValues(stepKey, "completed").Inc()
	}

	template, err := s.runWorkflow(ctx, run)
	if err != nil {
		return err
	}
	return s.advanceRun(ctx, run, template)
}

// OnStepFailed is called when a sensor reports step failure.
func (s *Service) OnStepFailed(ctx context.Context, tenantID shared.ID, runID, stepKey, errorMessage, errorCode string) error {
	s.logger.Info("step failed", "run_id", logger.SanitizeValue(runID), "step_key", logger.SanitizeValue(stepKey), "error", logger.SanitizeValue(errorMessage))

	rid, err := shared.IDFromString(runID)
	if err != nil {
		return err
	}

	// Get the run
	run, err := s.stepResultRun(ctx, tenantID, rid)
	if err != nil {
		return err
	}

	// A run that already reached a terminal state (canceled by the user, reaped
	// as a timeout, failed) stays there. Without this a sensor that kept
	// working after a cancel flipped the canceled run to "completed" and the
	// scan counted it as a successful run. Checked before the batch logic so a
	// late batch result cannot settle a finished run either.
	if run.IsComplete() {
		s.logger.Info("ignoring step result for a run that already finished",
			"run_id", runID, "step_key", stepKey, "run_status", string(run.Status))
		return nil
	}

	stepRun := run.GetStepRun(stepKey)
	if s.stepAlreadyFinished(run, stepRun, "failed") {
		return nil
	}
	if b := s.checkStepBatches(ctx, run, stepRun); b.batched {
		if b.wait {
			return nil // the batch's error stays on its command; the last batch reports
		}
		return s.settleBatchedStep(ctx, run, stepRun, b)
	}
	return s.failStep(ctx, run, stepRun, errorMessage, errorCode)
}

// stepAlreadyFinished reports (and logs) a result for a step run that already
// reached a terminal state. A finished step is final, like a finished run: a
// duplicate completion (a sensor retrying its report, a second command of the
// same step) or a failure that arrives after the step completed must not
// overwrite its outcome, recount its findings or settle the run a second time.
// The repository refuses such a write too (ErrStepRunAlreadyFinished); this
// check keeps the caller from acting on a result it is about to discard.
func (s *Service) stepAlreadyFinished(run *scanrun.Run, stepRun *scanrun.StepRun, outcome string) bool {
	if stepRun == nil || !stepRun.IsComplete() {
		return false
	}
	s.logger.Info("ignoring step result for a step that already finished",
		"run_id", run.ID.String(), "step_key", stepRun.StepKey,
		"step_status", string(stepRun.Status), "reported", outcome)
	return true
}

// settleBatchedStep records the outcome of a batched step once its last batch
// finished and at least one batch failed: failed when every batch failed,
// partial when some batches completed (their results are kept). A batched
// step is never retried as a step: a retry would re-dispatch it through the
// generic step path, without zone routing.
func (s *Service) settleBatchedStep(ctx context.Context, run *scanrun.Run, stepRun *scanrun.StepRun, b stepBatches) error {
	if b.failed >= b.total {
		return s.failStep(ctx, run, stepRun, b.summary(), errCodeBatchFailed)
	}
	if stepRun != nil {
		stepRun.Partial(b.findings, b.summary(), errCodeBatchFailed)
		if err := s.stepRunRepo.Update(ctx, stepRun); err != nil {
			s.logger.Error("failed to record partial step run", "step_key", stepRun.StepKey, "error", err)
		}
		metrics.StepRunsTotal.WithLabelValues(stepRun.StepKey, "partial").Inc()
	}
	template, err := s.runWorkflow(ctx, run)
	if err != nil {
		return err
	}
	return s.advanceRun(ctx, run, template)
}

// failStep records a step failure and settles the run.
//
// The failure is classified (D7): a failure a retry cannot fix (no such
// scanner on the sensor, target refused, nothing to scan, no sensor) keeps
// its class code, which the run-level retry controller never retries. Retries
// happen at run level only; the step-level retry that used to sit here could
// never fire (StepRun.CanRetry needs a step that is already failed, and a
// failure arrives while the step is still running).
func (s *Service) failStep(ctx context.Context, run *scanrun.Run, stepRun *scanrun.StepRun, errorMessage, errorCode string) error {
	if scanrun.IsClaimSkipCode(errorCode) {
		return s.skipStepAtClaim(ctx, run, stepRun, errorMessage, errorCode)
	}
	if stepRun != nil {
		code, _ := scanrun.ClassifyStepFailure(errorCode, errorMessage)
		stepRun.Fail(errorMessage, code)
		// FIXED: Don't silently suppress errors - log them instead
		if err := s.stepRunRepo.Update(ctx, stepRun); err != nil {
			s.logger.Error("failed to update step run status to failed", "step_key", stepRun.StepKey, "error", err)
		}
		// Record failed step metric
		metrics.StepRunsTotal.WithLabelValues(stepRun.StepKey, "failed").Inc()
	}

	// Get template to check fail_fast setting
	template, err := s.runWorkflow(ctx, run)
	if err != nil {
		return err
	}

	// If fail_fast, mark run as failed
	if template.Settings.FailFast {
		s.refreshStepRuns(ctx, run)
		st := s.calculateRunStats(run)
		s.updateRunStats(ctx, run, st)
		s.finishRun(ctx, run, scanrun.RunStatusFailed, "Scan workflow failed: "+errorMessage, st.findings)
		return nil
	}

	return s.advanceRun(ctx, run, template)
}

// skipStepAtClaim records a step whose work the claim refused by a decision
// of the organization (SOURCE_RETIRED: its tool is retired as a source on
// the sensor, and no other sensor may run it). The step is skipped with the
// reason, never failed, so fail_fast does not stop the run: the steps that
// need its results are skipped as DEPENDENCY_SKIPPED and the rest goes on.
func (s *Service) skipStepAtClaim(ctx context.Context, run *scanrun.Run, stepRun *scanrun.StepRun, reason, code string) error {
	if stepRun != nil {
		stepRun.SkipWithCode(reason, code)
		if err := s.stepRunRepo.Update(ctx, stepRun); err != nil {
			s.logger.Error("failed to record a step skipped at claim", "step_key", stepRun.StepKey, "error", err)
		}
		metrics.StepRunsTotal.WithLabelValues(stepRun.StepKey, "skipped").Inc()
	}
	template, err := s.runWorkflow(ctx, run)
	if err != nil {
		return err
	}
	return s.advanceRun(ctx, run, template)
}

// advanceRun runs after a step settled: it skips the steps whose dependencies
// can no longer succeed, records the run's counters, and either settles the
// run (every step finished) or schedules the steps that became runnable.
func (s *Service) advanceRun(ctx context.Context, run *scanrun.Run, template *scanworkflow.Workflow) error {
	// Whatever advancing does (next steps queued, skips, the run settled),
	// the live run map hears about it once it is done.
	defer s.notifyRun(run.TenantID, run.ID)
	s.refreshStepRuns(ctx, run)
	s.skipBlockedSteps(ctx, run, template)

	// Findings are summed from the stored step runs only (calculateRunStats):
	// adding the reported count on top used to count a step's findings twice.
	st := s.calculateRunStats(run)
	s.updateRunStats(ctx, run, st)

	if st.settled() < run.TotalSteps {
		// Schedule newly runnable steps (dependent steps whose dependencies are now complete)
		return s.scheduleRunnableSteps(ctx, run, template)
	}
	s.settleRun(ctx, run, st)
	return nil
}

// settleRun records the outcome of a run whose steps have all finished:
// completed when no step failed or ended partial, failed when no step
// produced results, partial otherwise (RFC-046 D5: some work done, some
// lost; the results are kept and the run is not retried as a whole).
func (s *Service) settleRun(ctx context.Context, run *scanrun.Run, st runStats) {
	qgResult := s.evaluateQualityGate(ctx, run)
	if qgResult != nil {
		run.SetQualityGateResult(qgResult)
		// FIXED: Don't silently suppress errors - log them instead
		if err := s.runRepo.Update(ctx, run); err != nil {
			s.logger.Error("failed to update run with quality gate result", "run_id", run.ID.String(), "error", err)
		}
	}
	qgPassed := qgResult == nil || qgResult.Passed
	s.recordReachCounts(ctx, run)

	// Targets zone routing could not place were never scanned (22c B7): a
	// run whose steps all finished but left targets out is partial, not
	// completed. Targets refused by policy (exclusions, ownership, act
	// scope) are not counted: the run did what it was allowed to do.
	outcome := st.outcome()
	uncovered := uncoveredTargetCount(run.Context)
	partialMsg := fmt.Sprintf("Scan run completed partially: %d of %d steps did not finish all their work", st.failed+st.partial, run.TotalSteps)
	if st.failed+st.partial == 0 && st.unsupported > 0 {
		partialMsg = fmt.Sprintf("Scan run completed partially: %d of %d steps were skipped because no tool or sensor here runs them (each step says why)", st.unsupported, run.TotalSteps)
	}
	if outcome == scanrun.RunStatusCompleted && uncovered > 0 {
		outcome = scanrun.RunStatusPartial
		partialMsg = fmt.Sprintf("Scan run completed, but %d target(s) were not scanned: no scan zone or sensor could reach them (see uncovered_targets)", uncovered)
	}

	switch outcome {
	case scanrun.RunStatusCompleted:
		if !s.finishRun(ctx, run, scanrun.RunStatusCompleted, "", st.findings) {
			return
		}

		s.logAudit(ctx, AuditContext{TenantID: run.TenantID.String()},
			NewSuccessEvent(audit.ActionScanRunCompleted, audit.ResourceTypeScanRun, run.ID.String()).
				WithMessage(fmt.Sprintf("Scan run completed successfully with %d findings", st.findings)).
				WithMetadata("completed_steps", st.completed).
				WithMetadata("total_findings", st.findings).
				WithMetadata("quality_gate_passed", qgPassed))
	case scanrun.RunStatusPartial:
		if !s.finishRun(ctx, run, scanrun.RunStatusPartial, partialMsg, st.findings) {
			return
		}
		s.logAudit(ctx, AuditContext{TenantID: run.TenantID.String()},
			NewSuccessEvent(audit.ActionScanRunPartial, audit.ResourceTypeScanRun, run.ID.String()).
				WithMessage(fmt.Sprintf("Scan run completed partially with %d findings (%d steps failed, %d partial)",
					st.findings, st.failed, st.partial)).
				WithMetadata("completed_steps", st.completed).
				WithMetadata("partial_steps", st.partial).
				WithMetadata("failed_steps", st.failed).
				WithMetadata("uncovered_targets", uncovered).
				WithMetadata("total_findings", st.findings).
				WithMetadata("quality_gate_passed", qgPassed))
	default:
		if !s.finishRun(ctx, run, scanrun.RunStatusFailed, failedRunMessage(run), st.findings) {
			return
		}
		s.logAudit(ctx, AuditContext{TenantID: run.TenantID.String()},
			NewFailureEvent(audit.ActionScanRunFailed, audit.ResourceTypeScanRun, run.ID.String(),
				fmt.Errorf("scan run completed with %d step failures", st.failed)).
				WithMessage(fmt.Sprintf("Scan run failed with %d step failures", st.failed)).
				WithMetadata("completed_steps", st.completed).
				WithMetadata("failed_steps", st.failed).
				WithMetadata("total_findings", st.findings).
				WithMetadata("quality_gate_passed", qgPassed))
	}
}

// failedRunMessage says why a run failed: the first failed step, its reason
// and its code (NO_MATCHING_TOOL, INCOMPATIBLE_TARGETS, ...), so the run
// shows the cause without opening its steps.
func failedRunMessage(run *scanrun.Run) string {
	for _, sr := range run.StepRuns {
		if sr == nil || sr.Status != scanrun.StepRunStatusFailed {
			continue
		}
		name := sr.StepName
		if name == "" {
			name = sr.StepKey
		}
		msg := fmt.Sprintf("Step %q failed", name)
		if sr.ErrorMessage != "" {
			msg += ": " + sr.ErrorMessage
		}
		if sr.ErrorCode != "" {
			msg += " (" + sr.ErrorCode + ")"
		}
		return msg
	}
	// No step failed: the run failed because the claim refused its work
	// (skipStepAtClaim). Name the first such step, its reason and code.
	for _, sr := range run.StepRuns {
		if sr == nil || sr.Status != scanrun.StepRunStatusSkipped || !scanrun.IsClaimSkipCode(sr.ErrorCode) {
			continue
		}
		name := sr.StepName
		if name == "" {
			name = sr.StepKey
		}
		return fmt.Sprintf("Step %q was not run: %s (%s)", name, sr.SkipReason, sr.ErrorCode)
	}
	return "Scan run completed with failures"
}

// uncoveredTargetCount is how many targets the run's zone routing could not
// place (the scan trigger records them): the zone summary's count, else the
// length of the (bounded) uncovered list.
func uncoveredTargetCount(runContext map[string]any) int {
	if routing, ok := runContext["zone_routing"].(map[string]any); ok {
		switch n := routing["uncovered_targets"].(type) {
		case int:
			if n > 0 {
				return n
			}
		case float64:
			if n > 0 {
				return int(n)
			}
		}
	}
	if v := reflect.ValueOf(runContext["uncovered_targets"]); v.IsValid() && v.Kind() == reflect.Slice {
		return v.Len()
	}
	return 0
}

// updateRunStats stores the run's step counters. A partial step is stored
// under failed_steps: the columns say how many steps finished all their work
// and how many did not, and still add up to the steps that settled.
func (s *Service) updateRunStats(ctx context.Context, run *scanrun.Run, st runStats) {
	// FIXED: Don't silently suppress errors - log them instead
	if err := s.runRepo.UpdateStats(ctx, run.TenantID, run.ID, st.completed, st.failed+st.partial, st.skipped, st.findings); err != nil {
		s.logger.Error("failed to update run stats", "run_id", run.ID.String(), "error", err)
	}
}

// errCodeBatchFailed is the step error code when a zone batch failed.
const errCodeBatchFailed = "BATCH_FAILED"

// stepBatches is what the zone batches of one step amount to (RFC-023).
type stepBatches struct {
	batched    bool // the step has more than one command
	wait       bool // another batch is still active, or another caller finalizes
	total      int
	failed     int
	findings   int
	skipped    int // targets the completed batches' sensors skipped
	unresolved int // of those, names that no longer resolve
	gaps       int // hosts the completed batches' sensors did not fully cover
	firstError string
	// Reach of the completed batches (RFC-089): targets tried, reached and
	// not reached, and how many batches reported reach at all.
	reachBatches, reachTargets, reached, unreached int
}

// partial is the outcome of a batched step whose batches all completed.
// The step fails as unreachable only when every batch reported its reach
// and no batch reached a target.
func (b stepBatches) partial() Partial {
	p := Partial{Skipped: b.skipped, Unresolvable: b.unresolved, Gaps: b.gaps, Unreached: b.unreached, Tried: b.reachTargets}
	if b.skipped > 0 {
		p.SkippedSummary = fmt.Sprintf("Completed with %d target(s) skipped by the sensor's local policy (see the tasks)", b.skipped)
	}
	if b.gaps > 0 {
		p.GapSummary = fmt.Sprintf("Completed with %d host(s) not fully covered (see the tasks)", b.gaps)
	}
	if b.unreached > 0 {
		p.UnreachedSummary = fmt.Sprintf("Completed with %d target(s) unreachable from the sensors (see the tasks)", b.unreached)
	}
	if b.reachBatches == b.total && b.reachTargets > 0 && b.reached == 0 && b.unreached > 0 {
		p.AllUnreached = true
		p.UnreachableMessage = fmt.Sprintf("No target was reachable from the sensors (%d target(s) in %d scan batches)", b.unreached, b.total)
	}
	return p
}

func (b stepBatches) summary() string {
	msg := fmt.Sprintf("%d of %d scan batches failed", b.failed, b.total)
	if b.firstError != "" {
		msg += ": " + b.firstError
	}
	if b.skipped > 0 {
		msg += fmt.Sprintf("; %d target(s) skipped by the sensor's local policy", b.skipped)
	}
	if b.gaps > 0 {
		msg += fmt.Sprintf("; %d host(s) not fully covered", b.gaps)
	}
	return msg
}

// checkStepBatches reports whether stepRun is a batched step and, if so,
// whether this caller should record its outcome now. A step with zero or one
// command is not batched and keeps the original single-command behavior.
func (s *Service) checkStepBatches(ctx context.Context, run *scanrun.Run, stepRun *scanrun.StepRun) stepBatches {
	gate, ok := s.commandRepo.(command.StepBatchGate)
	if !ok || stepRun == nil {
		return stepBatches{}
	}
	st, err := gate.StepBatchState(ctx, run.TenantID, stepRun.ID)
	if err != nil {
		s.logger.Error("failed to read step batches; settling the step from this command alone",
			"run_id", run.ID.String(), "step_key", stepRun.StepKey, "error", err)
		return stepBatches{}
	}
	// A streamed step is batched whatever its count (a later wave may add
	// commands) and waits while its stream is open: the closing wave or
	// the last command after it settles the step. The stream is read
	// before the commands, so a close that this read misses is followed by
	// a close-time check that sees this command finished (stream.go).
	streamed, open := s.streamStepOpen(ctx, run, stepRun)
	if streamed {
		st, err = gate.StepBatchState(ctx, run.TenantID, stepRun.ID)
		if err != nil {
			s.logger.Error("failed to read a streamed step's batches; it waits", "run_id", run.ID.String(), "step_key", stepRun.StepKey, "error", err)
			return stepBatches{batched: true, wait: true}
		}
	}
	if st.Total <= 1 && !streamed {
		return stepBatches{}
	}
	b := stepBatches{batched: true, total: st.Total, failed: st.Failed, findings: st.Findings, skipped: st.Skipped, unresolved: st.Unresolvable, gaps: st.Gaps, firstError: st.FirstError,
		reachBatches: st.ReachBatches, reachTargets: st.ReachTargets, reached: st.Reached, unreached: st.Unreached}
	if open {
		b.wait = true
		return b
	}
	if st.Active > 0 {
		s.logger.Info("scan batch finished; waiting for the others",
			"run_id", run.ID.String(), "step_key", stepRun.StepKey, "active", st.Active, "total", st.Total)
		b.wait = true
		return b
	}
	claimed, err := gate.ClaimStepFinalization(ctx, stepRun.ID)
	if err != nil {
		s.logger.Error("failed to claim step finalization", "run_id", run.ID.String(), "error", err)
		b.wait = true
		return b
	}
	b.wait = !claimed
	return b
}

// runStats counts a run's step runs by outcome.
type runStats struct {
	completed, partial, failed, skipped, findings int
	// unsupported: skipped steps no tool or sensor of the organization runs
	// (counted in skipped too); the run is then partial, never completed.
	unsupported int
	// refusedAtClaim: skipped steps whose work the claim refused
	// (SOURCE_RETIRED; counted in skipped and unsupported too). A run in
	// which no step produced results and one was refused failed: nothing
	// it was asked to run ran.
	refusedAtClaim int
}

// settled is how many steps reached an outcome that counts towards the run
// finishing.
func (st runStats) settled() int {
	return st.completed + st.partial + st.failed + st.skipped
}

// outcome is the run's status once every step settled: completed when no
// step failed, ended partial or was skipped for want of a tool or sensor,
// failed when steps failed and none produced results, partial otherwise.
func (st runStats) outcome() scanrun.RunStatus {
	switch {
	case st.failed == 0 && st.partial == 0 && st.unsupported == 0:
		return scanrun.RunStatusCompleted
	case st.completed == 0 && st.partial == 0 && st.refusedAtClaim > 0:
		return scanrun.RunStatusFailed
	case st.failed == 0 && st.partial == 0:
		return scanrun.RunStatusPartial
	case st.completed == 0 && st.partial == 0:
		return scanrun.RunStatusFailed
	default:
		return scanrun.RunStatusPartial
	}
}

// calculateRunStats calculates run statistics from step runs.
func (s *Service) calculateRunStats(run *scanrun.Run) runStats {
	var st runStats
	for _, sr := range run.StepRuns {
		switch sr.Status {
		case scanrun.StepRunStatusCompleted:
			st.completed++
			st.findings += sr.FindingsCount
		case scanrun.StepRunStatusPartial:
			st.partial++
			st.findings += sr.FindingsCount
		case scanrun.StepRunStatusFailed:
			st.failed++
		case scanrun.StepRunStatusSkipped:
			st.skipped++
			if sr.SkippedUnsupported() {
				st.unsupported++
			}
			if scanrun.IsClaimSkipCode(sr.ErrorCode) {
				st.refusedAtClaim++
			}
		}
	}
	return st
}

// evaluateQualityGate evaluates the quality gate for a completed scan run.
// Returns nil if quality gate is not configured or dependencies are not available.
func (s *Service) evaluateQualityGate(ctx context.Context, run *scanrun.Run) *scanprofile.QualityGateResult {
	// Check if QG dependencies are available
	if s.scanProfileRepo == nil || s.findingRepo == nil {
		return nil
	}

	// Check if run has a scan profile
	if run.ScanProfileID == nil {
		return nil
	}

	// Get the scan profile
	profile, err := s.scanProfileRepo.GetByTenantAndID(ctx, run.TenantID, *run.ScanProfileID)
	if err != nil {
		s.logger.Warn("failed to get scan profile for quality gate evaluation",
			"error", err,
			"profile_id", run.ScanProfileID.String(),
			"run_id", run.ID.String())
		return nil
	}

	// Verify tenant ownership
	if !profile.TenantID.Equals(run.TenantID) {
		s.logger.Warn("scan profile tenant mismatch",
			"profile_tenant", profile.TenantID.String(),
			"run_tenant", run.TenantID.String())
		return nil
	}

	// Check if quality gate is enabled
	if !profile.QualityGate.Enabled {
		return nil
	}

	// Get finding counts for this run
	// For scan runs, we need to aggregate findings from all step runs
	// The run.TotalFindings contains the count, but we need severity breakdown
	// We'll use the finding repository to get counts by severity

	// Note: We need a scan session ID or run ID to query findings.
	// For scan runs, findings are typically associated with a scan_session_id in the context.
	// Let's check if there's a scan_id we can use
	var scanID string
	if run.ScanID != nil {
		scanID = run.ScanID.String()
	} else if run.Context != nil {
		// Try to get scan_id from context
		if sid, ok := run.Context["scan_id"].(string); ok {
			scanID = sid
		}
	}

	if scanID == "" {
		s.logger.Debug("no scan_id available for quality gate evaluation", "run_id", run.ID.String())
		return nil
	}

	// Get finding counts by severity
	severityCounts, err := s.findingRepo.CountBySeverityForScan(ctx, run.TenantID, scanID)
	if err != nil {
		s.logger.Warn("failed to get finding counts for quality gate",
			"error", logger.SanitizeError(err),
			"scan_id", logger.SanitizeValue(scanID),
			"run_id", logger.SanitizeValue(run.ID.String()))
		return nil
	}

	// Convert to FindingCounts
	counts := scanprofile.FindingCounts{
		Critical: severityCounts.Critical,
		High:     severityCounts.High,
		Medium:   severityCounts.Medium,
		Low:      severityCounts.Low,
		Info:     severityCounts.Info,
		Total:    severityCounts.Total,
	}

	// Evaluate quality gate
	result := profile.QualityGate.Evaluate(counts)

	s.logger.Info("quality gate evaluated",
		"run_id", run.ID.String(),
		"passed", result.Passed,
		"breaches", len(result.Breaches),
		"counts", counts)

	return result
}

// evaluateCondition evaluates a step's condition.
func (s *Service) evaluateCondition(_ context.Context, step *scanworkflow.Step, run *scanrun.Run, _ *scanworkflow.Workflow) bool {
	return step.ConditionMet(run)
}

// GetRun retrieves a scan run by ID.
func (s *Service) GetRun(ctx context.Context, tenantID, runID string) (*scanrun.Run, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	rid, err := shared.IDFromString(runID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid run id", shared.ErrValidation)
	}

	return s.runRepo.GetByTenantAndID(ctx, tid, rid)
}

// GetRunWithSteps returns a run of tenantID with its step runs. A run of
// another tenant is not found: the tenant is part of the signature, so a
// caller cannot read a run by its id alone.
func (s *Service) GetRunWithSteps(ctx context.Context, tenantID, runID string) (*scanrun.Run, error) {
	run, err := s.GetRun(ctx, tenantID, runID)
	if err != nil {
		return nil, err
	}
	return s.runRepo.GetWithStepRuns(ctx, run.ID)
}

// RunTasks is a run's tasks as the runs page shows them.
type RunTasks struct {
	Summary scanrun.TaskSummary
	Items   []scanrun.Task
	// Truncated is true when the run has more tasks than Items holds.
	Truncated bool
	// NextCursor continues after Items (GET /scan-runs/{id}/tasks) when
	// Truncated; empty otherwise.
	NextCursor string
}

// DefaultRunTaskPageSize is the page size of a run's task list.
const DefaultRunTaskPageSize = 50

// RunTaskPage is one page of a run's tasks.
type RunTaskPage struct {
	Items []scanrun.Task
	// NextCursor continues after Items; empty on the last page.
	NextCursor string
}

// ListRunTasksPage returns one page of the tasks of run runID of tenantID, in
// dispatch order, after cursor (from the first task when empty). A run of
// another tenant is not found; a malformed cursor or a page size outside
// 1..scanrun.MaxRunTasks is a validation error.
func (s *Service) ListRunTasksPage(ctx context.Context, tenantID, runID, cursor string, limit int) (*RunTaskPage, error) {
	if limit == 0 {
		limit = DefaultRunTaskPageSize
	}
	if limit < 1 || limit > scanrun.MaxRunTasks {
		return nil, fmt.Errorf("%w: per_page must be between 1 and %d", shared.ErrValidation, scanrun.MaxRunTasks)
	}
	var after *scanrun.TaskCursor
	if cursor != "" {
		c, err := scanrun.DecodeTaskCursor(cursor)
		if err != nil {
			return nil, err
		}
		after = &c
	}
	// The run is read for the caller's tenant first: another tenant's run id
	// answers not found, exactly like GET /scan-runs/{id}.
	run, err := s.GetRun(ctx, tenantID, runID)
	if err != nil {
		return nil, err
	}
	pager, ok := s.commandRepo.(scanrun.TaskPager)
	if !ok {
		return &RunTaskPage{}, nil
	}
	// One extra row says whether another page follows.
	items, err := pager.ListRunTasksAfter(ctx, run.TenantID, run.ID, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &RunTaskPage{Items: items}
	if len(items) > limit {
		page.Items = items[:limit]
		page.NextCursor = scanrun.TaskCursorAfter(page.Items[limit-1]).Encode()
	}
	return page, nil
}

// GetRunTasks returns up to scanrun.MaxRunTasks tasks of a run of tenantID
// and the summary of all of them. Nil when the repository cannot read tasks.
// The caller must already have read the run for tenantID.
func (s *Service) GetRunTasks(ctx context.Context, run *scanrun.Run) (*RunTasks, error) {
	reader, ok := s.commandRepo.(scanrun.TaskReader)
	if !ok || run == nil {
		return nil, nil
	}
	items, sum, err := reader.ListRunTasks(ctx, run.TenantID, run.ID, scanrun.MaxRunTasks)
	if err != nil {
		return nil, err
	}
	out := &RunTasks{Summary: sum, Items: items, Truncated: sum.Total > len(items)}
	if out.Truncated && len(items) > 0 {
		out.NextCursor = scanrun.TaskCursorAfter(items[len(items)-1]).Encode()
	}
	return out, nil
}

// RunScanNames returns the name of the scan of each run in runs that belongs
// to a scan of tenantID, keyed by scan id. Nil when the repository cannot
// name scans. Every run must belong to tenantID; the read is scoped to it.
func (s *Service) RunScanNames(ctx context.Context, tenantID string, runs []*scanrun.Run) (map[shared.ID]string, error) {
	namer, ok := s.runRepo.(scanrun.RunScanNamer)
	if !ok || len(runs) == 0 {
		return nil, nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	seen := make(map[shared.ID]struct{}, len(runs))
	ids := make([]shared.ID, 0, len(runs))
	for _, r := range runs {
		if r.ScanID == nil {
			continue
		}
		if _, dup := seen[*r.ScanID]; dup {
			continue
		}
		seen[*r.ScanID] = struct{}{}
		ids = append(ids, *r.ScanID)
	}
	return namer.ScanNames(ctx, tid, ids)
}

// RunScanManagers returns, for each run in runs whose scan a platform policy
// manages (continuous coverage, enrichment, web verification), that policy's
// name keyed by scan id. Nil when the repository cannot say. Every run must
// belong to tenantID; the read is scoped to it.
func (s *Service) RunScanManagers(ctx context.Context, tenantID string, runs []*scanrun.Run) (map[shared.ID]string, error) {
	reader, ok := s.runRepo.(scanrun.RunScanManagerReader)
	if !ok || len(runs) == 0 {
		return nil, nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	seen := make(map[shared.ID]struct{}, len(runs))
	ids := make([]shared.ID, 0, len(runs))
	for _, r := range runs {
		if r.ScanID == nil {
			continue
		}
		if _, dup := seen[*r.ScanID]; dup {
			continue
		}
		seen[*r.ScanID] = struct{}{}
		ids = append(ids, *r.ScanID)
	}
	return reader.ScanManagers(ctx, tid, ids)
}

// RunTaskSummaries returns the task summary of each run in runs that has
// tasks, keyed by run id. Every run must belong to tenantID; the read is
// scoped to it.
func (s *Service) RunTaskSummaries(ctx context.Context, tenantID string, runs []*scanrun.Run) (map[shared.ID]scanrun.TaskSummary, error) {
	reader, ok := s.commandRepo.(scanrun.TaskReader)
	if !ok || len(runs) == 0 {
		return nil, nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	ids := make([]shared.ID, 0, len(runs))
	for _, r := range runs {
		ids = append(ids, r.ID)
	}
	return reader.TaskSummaries(ctx, tid, ids)
}

// ListRunsInput represents the input for listing runs.
type ListRunsInput struct {
	TenantID       string `json:"tenant_id" validate:"required,uuid"`
	ScanWorkflowID string `json:"scan_workflow_id" validate:"omitempty,uuid"`
	ScanID         string `json:"scan_id" validate:"omitempty,uuid"`
	AssetID        string `json:"asset_id" validate:"omitempty,uuid"`
	Status         string `json:"status" validate:"omitempty,oneof=pending running completed partial failed canceled timeout blocked"`
	// Kinds narrows to these run kinds (scan, quick, retest, ...).
	Kinds []string `json:"kind"`
	// IncludeSystem lists system runs too (hidden by default).
	IncludeSystem bool `json:"include_system"`
	// Origin narrows to runs of scans people own ("user") or that a platform
	// policy manages, such as continuous coverage ("system"). Empty lists both.
	Origin string `json:"origin"`
	// ExcludeKinds leaves these kinds out (set by the handler, not the
	// client: runs about a finding the caller may not see).
	ExcludeKinds []string `json:"-"`
	// Sort is one sort key, `field` or `-field` (scanrun.RunListSortFields);
	// an unknown field is a validation error.
	Sort    string `json:"sort"`
	Page    int    `json:"page"`
	PerPage int    `json:"per_page"`
}

// ListRuns lists scan runs with filters.
func (s *Service) ListRuns(ctx context.Context, input ListRunsInput) (pagination.Result[*scanrun.Run], error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return pagination.Result[*scanrun.Run]{}, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	sort, err := scanrun.ParseRunListSort(input.Sort)
	if err != nil {
		return pagination.Result[*scanrun.Run]{}, err
	}

	filter := scanrun.RunFilter{
		TenantID: &tenantID,
		Sort:     sort,
	}

	// A filter id that does not parse is refused: silently dropping it would
	// answer with every run of the tenant instead of the narrowed list.
	for _, f := range []struct {
		name, raw string
		dst       **shared.ID
	}{
		{"scan_workflow_id", input.ScanWorkflowID, &filter.ScanWorkflowID},
		{"scan_id", input.ScanID, &filter.ScanID},
		{"asset_id", input.AssetID, &filter.AssetID},
	} {
		if f.raw == "" {
			continue
		}
		id, err := shared.IDFromString(f.raw)
		if err != nil {
			return pagination.Result[*scanrun.Run]{}, fmt.Errorf("%w: invalid %s", shared.ErrValidation, f.name)
		}
		*f.dst = &id
	}

	for _, k := range input.Kinds {
		kind := scanrun.RunKind(k)
		if !kind.IsValid() {
			return pagination.Result[*scanrun.Run]{}, fmt.Errorf("%w: invalid kind", shared.ErrValidation)
		}
		filter.Kinds = append(filter.Kinds, kind)
	}
	for _, k := range input.ExcludeKinds {
		filter.ExcludeKinds = append(filter.ExcludeKinds, scanrun.RunKind(k))
	}
	origin := scanrun.RunOrigin(input.Origin)
	if !origin.Valid() {
		return pagination.Result[*scanrun.Run]{}, fmt.Errorf("%w: invalid origin", shared.ErrValidation)
	}
	filter.Origin = origin
	// System runs are housekeeping: hidden unless asked for or named.
	filter.ExcludeSystem = !input.IncludeSystem && len(filter.Kinds) == 0

	if input.Status != "" {
		st := scanrun.RunStatus(input.Status)
		if !st.IsValid() {
			return pagination.Result[*scanrun.Run]{}, fmt.Errorf("%w: invalid status", shared.ErrValidation)
		}
		filter.Status = &st
	}

	page := pagination.New(input.Page, input.PerPage)
	return s.runRepo.List(ctx, filter, page)
}

// CancelRun cancels a scan run, its open step runs and its open commands
// (RFC-046 §8, D12). The sensors holding those commands are told to stop on
// their next heartbeat (cancel_command_ids); an offline sensor is told when
// it comes back and reports what it runs, and its canceled commands are never
// re-queued by the expired-lease sweep.
//
// Idempotent: canceling a run that is already canceled succeeds and closes
// anything a previous attempt left open, without recording the run again.
// Canceling a run that finished otherwise is INVALID_STATE. A run of another
// tenant is not found.
func (s *Service) CancelRun(ctx context.Context, tenantID, runID string) error {
	run, err := s.GetRun(ctx, tenantID, runID)
	if err != nil {
		return err
	}

	if run.Status == scanrun.RunStatusCanceled {
		s.closeCanceledRun(ctx, run)
		return nil
	}
	if run.IsComplete() {
		return shared.NewDomainError("INVALID_STATE", "scan run is already complete", shared.ErrValidation)
	}

	// Through the guarded status transition, not a full-row write of the copy
	// read above: if the run finished in the meantime the cancel is refused
	// instead of turning a completed run into a canceled one (and counting it
	// on the scan a second time).
	err = s.runRepo.UpdateStatus(ctx, run.TenantID, run.ID, scanrun.RunStatusCanceled, "Canceled by user")
	if errors.Is(err, scanrun.ErrRunAlreadyFinished) {
		// Another cancel won the race: same outcome, nothing more to record.
		if cur, gerr := s.GetRun(ctx, tenantID, runID); gerr == nil && cur.Status == scanrun.RunStatusCanceled {
			s.closeCanceledRun(ctx, cur)
			return nil
		}
		return shared.NewDomainError("INVALID_STATE", "scan run is already complete", shared.ErrValidation)
	}
	if err != nil {
		return err
	}
	run.Cancel()
	metrics.ScanRunsInProgress.WithLabelValues().Dec()
	metrics.ScanRunsTotal.WithLabelValues(string(scanrun.RunStatusCanceled)).Inc()

	closure := s.closeCanceledRun(ctx, run)
	s.notifyRun(run.TenantID, run.ID)
	// A split run's zone runs are canceled with it (zone_split.go).
	s.cancelZoneChildren(ctx, run)
	if run.ParentRunID != nil {
		s.settleSplitParent(ctx, run)
	} else {
		s.recordScanRun(ctx, run, string(scanrun.RunStatusCanceled))
		// A canceled run finished too: automations listening for finished
		// runs hear about it (research/62 P0-11).
		if s.runCompleted != nil {
			s.runCompleted(ctx, run)
		}
	}

	event := NewSuccessEvent(audit.ActionScanRunCanceled, audit.ResourceTypeScanRun, runID).
		WithMessage("Scan run canceled").
		WithMetadata("canceled_steps", closure.Steps).
		WithMetadata("canceled_commands", closure.Commands).
		WithMetadata("sensors_told_to_stop", len(closure.Sensors))
	if run.ScanID != nil {
		event = event.WithMetadata("scan_id", run.ScanID.String())
	}
	s.logAudit(ctx, AuditContext{TenantID: tenantID}, event)

	return nil
}

// closeCanceledRun ends the open step runs and commands of a canceled run.
// Best effort: the run is already canceled, and a failure here is retried by
// canceling again (idempotent) or settled by the timeout reaper.
func (s *Service) closeCanceledRun(ctx context.Context, run *scanrun.Run) scanrun.CanceledRunClosure {
	if closer, ok := s.runRepo.(scanrun.CanceledRunCloser); ok {
		closure, err := closer.CloseCanceledRun(ctx, run.TenantID, run.ID)
		if err != nil {
			s.logger.Warn("failed to close the canceled run's steps and commands",
				"run_id", run.ID.String(), "error", err)
			return scanrun.CanceledRunClosure{}
		}
		if closure.Steps > 0 || closure.Commands > 0 {
			s.logger.Info("closed canceled run", "run_id", run.ID.String(),
				"steps", closure.Steps, "commands", closure.Commands, "sensors", len(closure.Sensors))
		}
		return closure
	}
	// Repositories without the closer: commands only, as before.
	if s.commandRepo == nil {
		return scanrun.CanceledRunClosure{}
	}
	n, err := s.commandRepo.CancelByScanRunID(ctx, run.TenantID, run.ID)
	if err != nil {
		s.logger.Warn("failed to cancel commands for scan run", "run_id", run.ID.String(), "error", err)
		return scanrun.CanceledRunClosure{}
	}
	return scanrun.CanceledRunClosure{Commands: n}
}

// CompleteStepRun marks a step run as completed (called by sensor).
func (s *Service) CompleteStepRun(ctx context.Context, stepRunID string, findingsCount int, output map[string]any) error {
	srid, err := shared.IDFromString(stepRunID)
	if err != nil {
		return fmt.Errorf("%w: invalid step run id", shared.ErrValidation)
	}

	return s.stepRunRepo.Complete(ctx, srid, findingsCount, output)
}

// FailStepRun marks a step run as failed (called by sensor).
func (s *Service) FailStepRun(ctx context.Context, stepRunID, errorMessage, errorCode string) error {
	srid, err := shared.IDFromString(stepRunID)
	if err != nil {
		return fmt.Errorf("%w: invalid step run id", shared.ErrValidation)
	}

	return s.stepRunRepo.UpdateStatus(ctx, srid, scanrun.StepRunStatusFailed, errorMessage, errorCode)
}

// tenantRunnerOnly reports whether the run's scan may run only on the
// tenant's own sensors (the scan trigger records it as tenant_runner_only).
func tenantRunnerOnly(runContext map[string]any) bool {
	v, _ := runContext["tenant_runner_only"].(bool)
	return v
}

// AdvanceRun re-evaluates a run right after its trigger queued the first
// steps (scan.RunAdvancer): a step that could not be queued is failed, its
// dependents are skipped, and a run in which nothing else can run settles at
// once with that step's reason.
func (s *Service) AdvanceRun(ctx context.Context, run *scanrun.Run) error {
	if run == nil {
		return fmt.Errorf("%w: run is required", shared.ErrValidation)
	}
	template, err := s.runWorkflow(ctx, run)
	if err != nil {
		return fmt.Errorf("load the run's workflow: %w", err)
	}
	if template == nil {
		return fmt.Errorf("%w: the run's workflow", shared.ErrNotFound)
	}
	return s.advanceRun(ctx, run, template)
}

// QueueRunStep queues one step of a run: the dispatcher a scan's workflow
// trigger hands its first steps to, so every step command of every run is
// built by queueStepForExecutionWithSettings (research/27 P0-2). A step that
// cannot be queued is failed with the reason's code and the error returned.
func (s *Service) QueueRunStep(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step) error {
	if run == nil || step == nil {
		return fmt.Errorf("%w: run and step are required", shared.ErrValidation)
	}
	template, err := s.runWorkflow(ctx, run)
	if err != nil {
		return fmt.Errorf("load the run's template: %w", err)
	}
	if template == nil {
		return fmt.Errorf("%w: the run's template", shared.ErrNotFound)
	}
	stepRun := run.GetStepRun(step.StepKey)
	if stepRun == nil {
		if stepRun, err = s.stepRunRepo.GetByStepKey(ctx, run.ID, step.StepKey); err != nil {
			return fmt.Errorf("load step run %s: %w", step.StepKey, err)
		}
	}
	if qerr := s.queueStepForExecutionWithSettings(ctx, run, step, stepRun, template.Settings, predecessorsOf(template, step), queueOpts{}); qerr != nil {
		if errors.Is(qerr, errStageAlreadyPlanned) {
			return nil // queued by a concurrent call
		}
		if errors.Is(qerr, errStageScopeWait) {
			// Still pending: the caller advances the run, and the stall
			// repair after it, until the check can be made.
			s.logScopeWait(run, step, qerr)
			return scanapp.ErrStepSettled
		}
		var noInputs *noInputsError
		if errors.As(qerr, &noInputs) {
			// Nothing to do (a host discovery step of a run of names):
			// settled without a command; the caller advances the run so
			// the steps after it start.
			s.settleNoInputs(ctx, stepRun, step.StepKey, noInputs)
			s.notifyRun(run.TenantID, run.ID)
			return scanapp.ErrStepSettled
		}
		if reason, code, ok := noToolSkip(step, qerr); ok && stepRun != nil {
			// A first step no tool runs: skipped with the reason; the
			// caller advances the run.
			stepRun.SkipWithCode(reason, code)
			if err := s.stepRunRepo.Update(ctx, stepRun); err != nil {
				s.logger.Error("failed to skip a step no tool runs", "step_key", step.StepKey, "error", err)
			}
			s.notifyRun(run.TenantID, run.ID)
			return scanapp.ErrStepSettled
		}
		s.failQueuedStep(ctx, stepRun, step.StepKey, qerr)
		s.notifyRun(run.TenantID, run.ID)
		return qerr
	}
	s.notifyRun(run.TenantID, run.ID)
	return nil
}

// logScopeWait says why a step stays pending.
func (s *Service) logScopeWait(run *scanrun.Run, step *scanworkflow.Step, err error) {
	s.logger.Warn("step not queued: the scope check could not be made; it is tried again",
		"run_id", run.ID.String(), "step_key", logger.SanitizeValue(step.StepKey), "error", logger.SanitizeError(err))
}

// settleNoInputs completes a step that has nothing to do, without a
// command: its successors run on what they have.
func (s *Service) settleNoInputs(ctx context.Context, stepRun *scanrun.StepRun, stepKey string, noInputs *noInputsError) {
	if stepRun == nil {
		return
	}
	stepRun.Complete(0, map[string]any{"no_inputs": true})
	stepRun.SkipReason = noInputs.Error()
	if uerr := s.stepRunRepo.Update(ctx, stepRun); uerr != nil {
		s.logger.Error("failed to settle a step with no inputs", "step_key", stepKey, "error", uerr)
	}
}

// failQueuedStep records a step that could not be queued: failed, with the
// domain code of the reason (INCOMPATIBLE_TARGETS, NO_MATCHING_TOOL, ...) or
// QUEUE_ERROR.
func (s *Service) failQueuedStep(ctx context.Context, stepRun *scanrun.StepRun, stepKey string, err error) {
	if stepRun == nil {
		return
	}
	code := "QUEUE_ERROR"
	var de *shared.DomainError
	if errors.As(err, &de) && de.Code != "" {
		code = de.Code
	}
	stepRun.Fail("Failed to queue: "+err.Error(), code)
	if uerr := s.stepRunRepo.Update(ctx, stepRun); uerr != nil {
		s.logger.Error("failed to update failed step run", "step_key", stepKey, "error", uerr)
	}
}

// NotifyRunsReaped hands the runs the timeout controller ended (timed out,
// partial at the deadline, failed for lack of a sensor) to the run-finished
// callback, like a run that settled on its own. Each run is read in its own
// tenant.
func (s *Service) NotifyRunsReaped(ctx context.Context, reaped []scanrun.ReapedRun) {
	if s.runCompleted == nil {
		return
	}
	for _, r := range reaped {
		run, err := s.runRepo.GetByTenantAndID(ctx, r.TenantID, r.RunID)
		if err != nil || run == nil || run.TenantID != r.TenantID || !run.IsComplete() {
			continue
		}
		s.runCompleted(ctx, run)
	}
}

// checkStepIntensity refuses a step whose resolved tool probes above the
// run's intensity (the capability's default tool fits it; a pinned or
// picked tool may not), and a passive step whose tool reaches its targets
// (RFC-071): a T0 step must only use third-party sources, recursive
// resolvers, a vendor API or no network.
func checkStepIntensity(run *scanrun.Run, step *scanworkflow.Step, resolved scanapp.StepTool) error {
	tier := scanapp.StepIntensityTier(step)
	if resolved.HasStage && int(resolved.Stage.Tier) > tier {
		tier = int(resolved.Stage.Tier)
	}
	if reason := scanapp.IntensitySkipReasonForTier(run, tier); reason != "" {
		return fmt.Errorf("%w: tool %s probes at %s, above the scan's %s intensity; not dispatched",
			shared.ErrValidation, resolved.Name, scandom.TierLabel(tier), scanapp.RunIntensity(run))
	}
	if resolved.HasStage && resolved.Stage.Tier.Passive() && stage.ToolNetwork(resolved.Name).TouchesTargets() {
		return fmt.Errorf("%w: passive step uses tool %s, which sends traffic to its targets; not dispatched",
			shared.ErrValidation, resolved.Name)
	}
	return nil
}

// collapseRegistrable gives a registry-level stage (a registration lookup)
// the registrable domain of each of its seed names, once: a registry has no
// record of a subdomain, so planning every name of a scan scope gives most
// of them an empty answer. A seed that is no domain name (an address) stays
// as it is for the kind gate to have decided; the order of first appearance
// is kept. A step with no explicit target list is left as is.
func collapseRegistrable(resolved scanapp.StepTool, st *scanapp.StepTargets, runContext map[string]any) *scanapp.StepTargets {
	if !resolved.HasStage || !stage.RegistryLevel(resolved.Stage.Key) {
		return st
	}
	targets := chunkTargets(st, runContext)
	if targets == nil {
		return st
	}
	seen := make(map[string]bool, len(targets))
	kept := make([]string, 0, len(targets))
	for _, t := range targets {
		if r, ok := stage.RegistrableDomain(t); ok {
			t = r
		}
		if !seen[t] {
			seen[t] = true
			kept = append(kept, t)
		}
	}
	out := &scanapp.StepTargets{Targets: kept}
	if st != nil {
		out.Refused, out.Reason = st.Refused, st.Reason
	}
	return out
}

// gateStepKinds keeps the step's targets whose kind its stage takes
// (stage.AcceptsKind) and adds the rest to the step's refusals. A target
// with a stored type (the run's target_types) is decided by the scanner type
// gate, except a range, which is refused here whatever its type. A step
// outside the catalog, or with no explicit target list, is left as is. A
// step left with nothing fails (INCOMPATIBLE_TARGETS); a chained step keeps
// an empty seed list, its targets come from its predecessors.
func gateStepKinds(resolved scanapp.StepTool, st *scanapp.StepTargets, runContext map[string]any, chained bool) (*scanapp.StepTargets, error) {
	if !resolved.HasStage {
		return st, nil
	}
	targets := chunkTargets(st, runContext)
	if targets == nil {
		return st, nil
	}
	types := runTargetTypes(runContext)
	kept, refused := resolved.Stage.FilterKinds(targets, func(t string) (asset.TypeRef, bool) { ref, ok := types[t]; return ref, ok })
	if len(refused) == 0 {
		return st, nil
	}
	out := &scanapp.StepTargets{Targets: kept}
	if st != nil {
		out.Refused, out.Reason = st.Refused, st.Reason
	}
	reason := resolved.Stage.DescribeRefusedKinds(refused)
	out.Refused += len(targets) - len(kept)
	if out.Reason != "" {
		out.Reason += "; "
	}
	out.Reason += reason
	if len(kept) == 0 && !chained {
		return nil, shared.NewDomainError("INCOMPATIBLE_TARGETS",
			"No target of this step can be scanned: "+reason+".", shared.ErrValidation)
	}
	return out, nil
}

// runTargetTypes reads the run's target_types (a map[string]string before
// the run is stored, a map[string]any after a JSON round trip): target ->
// its stored pair.
func runTargetTypes(rc map[string]any) map[string]asset.TypeRef {
	out := map[string]asset.TypeRef{}
	read := func(k, label string) {
		t, sub, _ := strings.Cut(label, "/")
		out[k] = asset.TypeRef{Type: asset.AssetType(t), SubType: sub}
	}
	switch m := rc[scanapp.RunContextKeyTargetTypes].(type) {
	case map[string]string:
		for k, v := range m {
			read(k, v)
		}
	case map[string]any:
		for k, v := range m {
			label, _ := v.(string)
			read(k, label)
		}
	}
	return out
}

// Run context keys recording the targets a run did not scan because of the
// targets themselves: summed from its steps when the run settles. They never
// change the run's status.
const (
	RunContextKeyUnreachableCount = StepOutputUnreachable
	RunContextKeySkippedCount     = StepOutputSkipped
	RunContextKeyNoLongerResolve  = StepOutputNoLongerResolve
)

// recordReachCounts sums the skipped and unreachable counts the steps
// recorded in their output into the run's context ("completed · N
// unreachable" in the console).
func (s *Service) recordReachCounts(ctx context.Context, run *scanrun.Run) {
	unreached, skipped, gone := 0, 0, 0
	for _, sr := range run.StepRuns {
		gone += outputCount(sr.Output, StepOutputNoLongerResolve)
		unreached += outputCount(sr.Output, StepOutputUnreachable)
		skipped += outputCount(sr.Output, StepOutputSkipped)
	}
	if unreached == 0 && skipped == 0 {
		return
	}
	if run.Context == nil {
		run.Context = map[string]any{}
	}
	if unreached > 0 {
		run.Context[RunContextKeyUnreachableCount] = unreached
	}
	if skipped > 0 {
		run.Context[RunContextKeySkippedCount] = skipped
	}
	if gone > 0 {
		run.Context[RunContextKeyNoLongerResolve] = min(gone, skipped)
	}
	if err := s.runRepo.Update(ctx, run); err != nil {
		s.logger.Error("failed to record the run's unreachable and skipped counts", "run_id", run.ID.String(), "error", err)
	}
}

// outputCount reads a count a step stored in its output: an int in memory, a
// float64 after the JSON round trip.
func outputCount(output map[string]any, key string) int {
	switch n := output[key].(type) {
	case int:
		return max(n, 0)
	case float64:
		return max(int(n), 0)
	}
	return 0
}

// recordEffectiveConfig stores what the step's first command carries (its
// standard params and where each came from) on the step run, so a run with
// no findings can say what it looked for. Best effort: a failure is logged
// and never stops the step.
func (s *Service) recordEffectiveConfig(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step, resolved scanapp.StepTool, stepRun *scanrun.StepRun, cmd *command.Command) {
	rec, ok := s.stepRunRepo.(scanrun.StepRunConfigRecorder)
	if !ok {
		return
	}
	var payload struct {
		Config map[string]any `json:"config"`
	}
	if err := json.Unmarshal(cmd.Payload, &payload); err != nil {
		return
	}
	cfg := scanapp.EffectiveConfigOf(run, step, resolved, payload.Config)
	if err := rec.SetEffectiveConfig(ctx, run.TenantID, stepRun.ID, cfg); err != nil {
		s.logger.Warn("failed to record the step's effective config", "step_key", logger.SanitizeValue(step.StepKey), "error", err)
	}
}
