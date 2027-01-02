package scan

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/stage"

	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/onetarget"
)

// =============================================================================
// Trigger Operations
// =============================================================================

// TriggerScanExecInput represents the input for triggering a scan execution.
type TriggerScanExecInput struct {
	TenantID    string         `json:"tenant_id" validate:"required,uuid"`
	ScanID      string         `json:"scan_id" validate:"required,uuid"`
	TriggeredBy string         `json:"triggered_by" validate:"omitempty,uuid"`
	Context     map[string]any `json:"context"`
	// RetryAttempt is set by the retry controller: the new run is created
	// with it, so the retry budget is enforced even when the run finishes
	// before anything could update it afterwards.
	RetryAttempt int `json:"-"`
	// TriggerType is recorded on the run; empty means manual. The scheduler
	// sends schedule (every run used to be recorded as manual).
	TriggerType scanworkflow.TriggerType `json:"-"`
	// SkipIfRunning refuses the trigger with ErrScanRunInProgress while the
	// scan has an active run (overlap policy for scheduled runs, D4: skip the
	// occurrence and record that it was skipped, never pile runs up).
	SkipIfRunning bool `json:"-"`
	// ScheduledFor is the schedule occurrence the scheduler claimed; the run
	// records it and a scan gets at most one run per occurrence
	// (scanrun.ErrOccurrenceAlreadyRun otherwise). nil for every other trigger.
	ScheduledFor *time.Time `json:"-"`
	// Interactive is a member's own "Run now" (POST /scans/{id}/trigger).
	// Pausing a scan turns its schedule off; it does not stop a member from
	// running it by hand. Automatic triggers (schedule, retry, automations)
	// still need the scan active. A disabled scan runs for nobody.
	Interactive bool `json:"-"`
	// NoBlockedRun: a refusal is returned to the caller without being
	// recorded as a blocked run (continuous coverage pauses the capability
	// with a readiness reason instead of writing a run per batch per pass).
	NoBlockedRun bool `json:"-"`
}

// ErrScanRunInProgress is returned when a trigger with SkipIfRunning finds
// the scan's previous run still active.
var ErrScanRunInProgress = scanrun.ErrScanRunActive

// ErrScanActorRequired is returned when a scan would be created (clone,
// import) without the person who owns it.
var ErrScanActorRequired = fmt.Errorf("%w: the acting user is required", shared.ErrValidation)

// ErrScanHasNoOwner is returned when a scheduled run is due for a scan with
// no owner (created_by): the account that created it was deleted, or it was
// saved without one. Such a run would act as the unrestricted system, so it
// is refused and the scan is paused (research 21b H2/H3, RFC-050 SP-3).
var ErrScanHasNoOwner = shared.NewDomainError("SCAN_HAS_NO_OWNER",
	"This scan has no owner, so its scheduled runs are refused and the scan was paused. An administrator can take ownership on the scan's page, then resume it.",
	shared.ErrValidation)

// ErrScanOwnerInactive is returned when a scheduled run is due for a scan
// whose owner is no longer an active member; the scan is paused.
var ErrScanOwnerInactive = shared.NewDomainError("SCAN_OWNER_INACTIVE",
	"This scan's owner is disabled or left the organization, so the scan was paused. An administrator can take ownership on the scan's page, then resume it.",
	shared.ErrValidation)

// OwnerActivity reports whether a user is an active member of a tenant with
// an active account (postgres.AccessControlRepository.IsActiveTenantMember).
type OwnerActivity interface {
	IsActiveTenantMember(ctx context.Context, tenantID, userID shared.ID) (bool, error)
}

// SetOwnerActivity wires the owner check of scheduled runs.
func (s *Service) SetOwnerActivity(o OwnerActivity) { s.ownerActivity = o }

// refuseOwnerlessSchedule stops a scheduled run that would act for nobody:
// a scan without an owner, or whose owner is no longer an active member, is
// refused; triggerAndRecord then records the blocked run and pauses the scan
// (pauseAfterOwnerRefusal). A lookup error refuses (fail closed).
func (s *Service) refuseOwnerlessSchedule(ctx context.Context, sc *scan.Scan) error {
	if sc.CreatedBy == nil || sc.CreatedBy.IsZero() {
		s.logAudit(ctx, AuditContext{TenantID: sc.TenantID.String()},
			NewFailureEvent(audit.ActionScanConfigTriggered, audit.ResourceTypeScanConfig, sc.ID.String(), ErrScanHasNoOwner).
				WithResourceName(sc.Name).WithMessage("Scheduled run refused and scan paused: the scan has no owner"))
		return ErrScanHasNoOwner
	}
	if s.ownerActivity == nil {
		return nil
	}
	active, err := s.ownerActivity.IsActiveTenantMember(ctx, sc.TenantID, *sc.CreatedBy)
	if err != nil {
		return fmt.Errorf("check scan owner, run refused: %w", err)
	}
	if active {
		return nil
	}
	s.logAudit(ctx, AuditContext{TenantID: sc.TenantID.String()},
		NewFailureEvent(audit.ActionScanConfigTriggered, audit.ResourceTypeScanConfig, sc.ID.String(), ErrScanOwnerInactive).
			WithResourceName(sc.Name).WithMessage("Scheduled run refused and scan paused: the owner is not an active member"))
	return ErrScanOwnerInactive
}

// TriggerScan triggers a scan execution.
func (s *Service) TriggerScan(ctx context.Context, input TriggerScanExecInput) (*scanrun.Run, error) {
	s.logger.Info("triggering scan", "scan_id", input.ScanID)

	sc, err := s.GetScan(ctx, input.TenantID, input.ScanID)
	if err != nil {
		return nil, err
	}
	// A managed scan runs only when its policy starts it (or the platform
	// retries it, TriggeredBy naming no user): not on a member's "Run now", not
	// as an approved or emergency run of a member, not from an automation.
	if sc.IsManaged() && (input.Interactive || userIDPtr(input.TriggeredBy) != nil || input.TriggerType == scanworkflow.TriggerTypeAutomation) {
		return nil, ErrScanManagedByPolicy
	}
	return s.triggerAndRecord(ctx, sc, input)
}

// triggerAndRecord triggers a loaded scan as TriggerScan does: a refusal
// becomes a blocked run, the scan's run summary is refreshed and the trigger
// is audited. The run uses sc as given (its targets included).
func (s *Service) triggerAndRecord(ctx context.Context, sc *scan.Scan, input TriggerScanExecInput) (*scanrun.Run, error) {
	if input.TriggerType == "" {
		input.TriggerType = scanworkflow.TriggerTypeManual
	}

	trace := &selectionTrace{}
	run, err := s.triggerLoadedScan(context.WithValue(ctx, selectionTraceKey{}, trace), sc, input)
	if err != nil {
		err = s.explainMissingReference(sc, err)
		// A refusal of an automatic trigger (schedule, retry, automation)
		// becomes a blocked run with its reason: nobody reads its answer, so
		// the run list is where it shows. A member's own "Run now" gets the
		// refusal as its answer (4xx) and creates nothing: the refusal is
		// audited instead. Either way the scan's summary is recomputed from
		// its runs (a run that failed while starting is one of them).
		switch {
		case input.Interactive:
			s.auditInteractiveRefusal(ctx, sc, input, trace, err)
		case !input.NoBlockedRun:
			s.recordBlockedRun(ctx, sc, input, input.TriggerType, err)
			s.auditSelectionRefusal(ctx, sc, input, trace, err)
		}
		// After the blocked run: a pause clears the next run, so a crash
		// between the two must not leave a paused scan with no record of why.
		s.pauseAfterOwnerRefusal(ctx, sc, err)
		s.refreshRunSummary(ctx, sc)
		return nil, err
	}
	s.refreshRunSummary(ctx, sc)

	// Audit log: scan triggered
	s.logAudit(ctx, AuditContext{TenantID: input.TenantID, ActorID: input.TriggeredBy},
		trace.auditSelectionRun(NewSuccessEvent(audit.ActionScanConfigTriggered, audit.ResourceTypeScanConfig, sc.ID.String()).
			WithResourceName(sc.Name).
			WithMessage(fmt.Sprintf("Scan config '%s' triggered", sc.Name)).
			WithMetadata("run_id", run.ID.String()).
			WithMetadata("scan_type", string(sc.ScanType)), sc, sentTargets(run)))

	s.logger.Info("scan triggered", "scan_id", sc.ID.String(), "run_id", run.ID.String())
	return run, nil
}

// CodeScanDependencyMissing refuses a trigger when something the scan uses
// (a workflow step's tool, a profile, ...) was not found. The scan itself
// was loaded, so "not found" must not read as the scan being missing.
const CodeScanDependencyMissing = "SCAN_DEPENDENCY_MISSING"

// explainMissingReference turns a not-found error from the trigger gates
// into SCAN_DEPENDENCY_MISSING, unless it already carries its own code (the
// scan's workflow: PIPELINE_NOT_FOUND, SCAN_WORKFLOW_NOT_FOUND). The scan
// was loaded for the caller's tenant before any gate ran, so a bare
// not-found below it is always about a reference. The original error is
// logged (it may name internals); the refusal names none, and as a domain
// error it is recorded as a blocked run, so a scheduled trigger that fails
// this way shows on the scan instead of failing silently.
func (s *Service) explainMissingReference(sc *scan.Scan, err error) error {
	if !errors.Is(err, shared.ErrNotFound) {
		return err
	}
	var de *shared.DomainError
	if errors.As(err, &de) && (de.Code == CodePipelineNotFound || de.Code == scanworkflow.ErrScanWorkflowNotFound.Code || de.Code == CodeScanDependencyMissing) {
		return err
	}
	s.logger.Warn("scan trigger refused: a reference of the scan was not found",
		"scan_id", sc.ID.String(), "error", logger.SanitizeError(err))
	refusal := shared.NewDomainError(CodeScanDependencyMissing,
		"Something this scan uses was not found, for example the tool of a workflow step. Check the scan and its workflow, then run it again.",
		shared.ErrNotFound)
	var started *runStartError
	if errors.As(err, &started) {
		return afterRunCreated(refusal)
	}
	return refusal
}

// triggerLoadedScan runs every trigger gate and dispatches the scan's run.
// An error before the run exists is a refusal (TriggerScan records it as a
// blocked run); one after is wrapped with afterRunCreated.
func (s *Service) triggerLoadedScan(ctx context.Context, sc *scan.Scan, input TriggerScanExecInput) (*scanrun.Run, error) {
	// The tenant's excluded addresses are read once for the whole trigger
	// (exclusion_memo.go), not once per job.
	ctx = WithExclusionMemo(ctx, sc.TenantID)
	if sc.SettingUnreadable("asset_selection") {
		return nil, errSelectionUnreadable
	}
	if sc.SettingsUnreadable != "" {
		// Never run with guessed settings: the stored ones did not decode.
		return nil, fmt.Errorf("%w: this scan's saved step settings could not be read; open it, check its steps and save it again",
			shared.ErrValidation)
	}
	if !sc.CanTrigger() && !(input.Interactive && sc.Status == scan.StatusPaused) {
		// Give the user a specific, actionable error message based on the current state.
		var msg string
		switch sc.Status {
		case scan.StatusPaused:
			msg = "This scan is paused: its schedule is off and automatic runs are refused. Resume it, or run it by hand."
		case scan.StatusDisabled:
			msg = "This scan is disabled. Activate it first to run it."
		default:
			msg = fmt.Sprintf("This scan cannot run while it is %s. Only active scans can run.", sc.Status)
		}
		return nil, shared.NewDomainError("SCAN_NOT_TRIGGERABLE", msg, shared.ErrValidation)
	}
	// A scanner_config stored with a credential (before the platform refused
	// them) never reaches a command: the run is blocked with
	// SCANNER_CONFIG_SECRET until the setting is removed.
	if err := scan.RefuseConfigSecrets(sc.ScannerConfig); err != nil {
		return nil, err
	}

	// The workflow a workflow scan runs, before any gate reads its steps:
	// the organization's own or a shared system template, never another
	// organization's private workflow.
	var workflow *scanworkflow.Workflow
	if sc.ScanType == scan.ScanTypeWorkflow {
		wf, werr := s.runnableWorkflow(ctx, sc)
		if werr != nil {
			return nil, werr
		}
		workflow = wf
	}

	// NOTE: Concurrent run limits are now checked atomically in CreateRunIfUnderLimit
	// to prevent race conditions where multiple triggers bypass the limit.
	// This early check only saves the work of resolving targets for an
	// occurrence that will be skipped; the guarantee is the same check in
	// CreateRunIfUnderLimit, under the scan row lock, for every scheduled run.
	if input.SkipIfRunning {
		active, err := s.runRepo.CountActiveByScanID(ctx, sc.ID)
		if err != nil {
			return nil, fmt.Errorf("failed to check active runs: %w", err)
		}
		if active > 0 {
			return nil, ErrScanRunInProgress
		}
	}
	triggerType := input.TriggerType
	// A scheduled run acts as the scan's owner: refuse when there is none
	// and pause when the owner is no longer an active member.
	if triggerType == scanworkflow.TriggerTypeSchedule {
		if err := s.refuseOwnerlessSchedule(ctx, sc); err != nil {
			return nil, err
		}
	}
	// The scan's rule, once for this run: the approval rules below and the
	// dispatch read the same assets (asset_selection.go).
	ctx, err := s.withSelection(ctx, sc)
	if err != nil {
		return nil, err
	}

	// Passive only: no run above passive without active scanning.
	if err := s.requireActiveScanning(ctx, sc); err != nil {
		return nil, err
	}

	// Scan approval (RFC-073): a scan the organization's rules hold runs only
	// under an approval of its current definition.
	if err := s.requireApproval(ctx, sc, input.TriggeredBy); err != nil {
		return nil, err
	}

	// Which rules a single-scanner run uses (rule_sources.go): resolved
	// once, before the opt-in check, so a platform-only run is not refused
	// for templates it does not send. The value in the run context is this
	// one, never a caller's.
	if input.Context == nil {
		input.Context = map[string]any{}
	}
	delete(input.Context, RunContextKeyRuleSources)
	if sc.ScanType == scan.ScanTypeSingle {
		rs, err := s.applyRuleSourcesAtTrigger(ctx, sc)
		if err != nil {
			return nil, err
		}
		input.Context[RunContextKeyRuleSources] = string(rs)
	}

	// The organization's sensor opt-ins (research/25 D3): interactsh is
	// removed for this run, custom templates refuse the trigger.
	optInWarning, err := s.applyOptInsAtTrigger(ctx, sc)
	if err != nil {
		return nil, err
	}
	if optInWarning != "" {
		if input.Context == nil {
			input.Context = map[string]any{}
		}
		warnings, _ := input.Context["dispatch_warnings"].([]string)
		input.Context["dispatch_warnings"] = append(warnings, optInWarning)
	}

	// A scanner above the scan's intensity never runs (RFC-071).
	if err := refuseRunAboveIntensity(sc); err != nil {
		return nil, err
	}

	// A workflow runs as far as the organization's tools and sensors
	// support (step_support.go): a step nothing here runs is skipped with
	// its reason, and only a trigger in which no step can run is refused
	// (NO_RUNNABLE_STEPS). A single scanner is the scan's one step: a tool
	// that is gone or off, or that no online sensor may run, refuses it.
	var stepSkips map[string]StepSkip
	if sc.ScanType == scan.ScanTypeWorkflow {
		steps, serr := s.stepRepo.GetByScanWorkflowID(ctx, workflow.ID)
		if serr != nil {
			return nil, fmt.Errorf("failed to get scan workflow steps: %w", serr)
		}
		if stepSkips, err = s.workflowStepSkips(ctx, sc, workflow, steps); err != nil {
			return nil, err
		}
	} else {
		if err := s.validateToolsAtTriggerTime(ctx, sc); err != nil {
			return nil, err
		}
		if err := s.checkScanToolsDispatchable(ctx, sc); err != nil {
			return nil, err
		}
	}

	// A wildcard pattern: its root domain for a discovery tool, refused for
	// any other (scans saved before this rule, or edited in the database).
	sc, err = s.applyWildcardTargets(ctx, sc)
	if err != nil {
		return nil, err
	}

	// Check sensor availability before triggering - must have an online sensor
	toolToCheck := ""
	if sc.ScanType == scan.ScanTypeSingle && sc.ScannerName != "" {
		toolToCheck = sc.ScannerName
	}
	sensorAvail := s.sensorSelector.CheckSensorAvailability(ctx, sc.TenantID, toolToCheck, sc.RunOnTenantRunner)
	if !sensorAvail.Available {
		return nil, shared.NewDomainError(
			"NO_SENSOR_AVAILABLE",
			sensorAvail.Message,
			shared.ErrValidation,
		)
	}

	// Execute based on scan type
	if sc.ScanType == scan.ScanTypeWorkflow {
		return s.triggerWorkflow(ctx, sc, workflow, stepSkips, triggerType, input.TriggeredBy, input.Context, input.RetryAttempt, input.ScheduledFor)
	}
	return s.triggerSingleScan(ctx, sc, triggerType, input.TriggeredBy, input.Context, input.RetryAttempt, input.ScheduledFor)
}

// CodePipelineNotFound refuses a workflow scan whose workflow is gone, or is
// not one the scan's organization may run.
const CodePipelineNotFound = "PIPELINE_NOT_FOUND"

// errPipelineNotFound is the refusal for a workflow the scan cannot use. It
// names no id and reads the same for a deleted workflow and another
// organization's private one (no IDOR).
var errPipelineNotFound = shared.NewDomainError(CodePipelineNotFound,
	"This scan's workflow was not found: it may have been deleted. Edit the scan and choose another workflow.",
	shared.ErrNotFound)

// runnableWorkflow returns the workflow a workflow scan runs: the scan
// organization's own workflow, or a shared system template, which every
// organization runs whatever organization its row is stored under (the
// platform's system tenant). Another organization's private workflow is
// errPipelineNotFound, like a missing one. A retired workflow is
// ErrScanWorkflowRetired and an inactive one PIPELINE_DISABLED.
func (s *Service) runnableWorkflow(ctx context.Context, sc *scan.Scan) (*scanworkflow.Workflow, error) {
	if sc.ScanWorkflowID == nil {
		return nil, fmt.Errorf("%w: scan_workflow_id is required for workflow", shared.ErrValidation)
	}
	wf, err := s.templateRepo.GetByTenantAndID(ctx, sc.TenantID, *sc.ScanWorkflowID)
	if errors.Is(err, shared.ErrNotFound) {
		wf, err = s.templateRepo.GetSystemTemplateByID(ctx, *sc.ScanWorkflowID)
	}
	if errors.Is(err, shared.ErrNotFound) || (err == nil && wf == nil) {
		return nil, errPipelineNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("load the scan workflow: %w", err)
	}
	if wf.RetiredAt != nil {
		return nil, scanworkflow.ErrScanWorkflowRetired
	}
	if !wf.IsActive {
		return nil, shared.NewDomainError(
			"PIPELINE_DISABLED",
			fmt.Sprintf("Scan workflow '%s' is disabled. Enable it or choose another scan workflow.", wf.Name),
			shared.ErrValidation,
		)
	}
	return wf, nil
}

// triggerWorkflow starts a run of a workflow scan; template is the scan's
// workflow from runnableWorkflow; skips are the steps nothing here runs
// (workflowStepSkips), recorded as skipped with their reasons.
func (s *Service) triggerWorkflow(ctx context.Context, sc *scan.Scan, template *scanworkflow.Workflow, skips map[string]StepSkip, triggerType scanworkflow.TriggerType, triggeredBy string, runContext map[string]any, retryAttempt int, scheduledFor *time.Time) (*scanrun.Run, error) {
	if template == nil {
		return nil, errPipelineNotFound
	}

	// Get workflow steps
	steps, err := s.stepRepo.GetByScanWorkflowID(ctx, template.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to get scan workflow steps: %w", err)
	}

	// Validate scan workflow has steps
	if len(steps) == 0 {
		return nil, shared.NewDomainError(
			"PIPELINE_EMPTY",
			fmt.Sprintf("Scan workflow '%s' has no steps. Add at least one step.", template.Name),
			shared.ErrValidation,
		)
	}

	// Build context
	if runContext == nil {
		runContext = make(map[string]any)
	}
	runContext["scan_id"] = sc.ID.String()
	runContext["asset_group_id"] = sc.AssetGroupID.String()
	recordSkippedTargets(sc, runContext)
	// The probe ceiling of every step (RFC-071), from the scan, never from
	// the trigger's context.
	runContext[RunContextKeyIntensity] = string(sc.EffectiveIntensity())
	runContext[scanrun.RunContextKeyDepth] = string(sc.EffectiveDepth())
	setRunStepParams(runContext, sc)
	if sc.TargetOptions.EffectiveCIDRMode() == scan.CIDRModeLiveness {
		runContext[RunContextKeyCIDRMode] = string(scan.CIDRModeLiveness)
	} else {
		delete(runContext, RunContextKeyCIDRMode)
	}
	runContext["tenant_runner_only"] = sc.RunOnTenantRunner
	// The zone of the run is the routing decision below, never a value from
	// the trigger context a caller sent: it stamps every step command and
	// decides which zone scan windows apply.
	delete(runContext, scanrun.RunContextKeyScanZoneID)
	delete(runContext, scanrun.RunContextKeySensorRouting)
	// Who the run acts for (act scope of chained stages): the person who
	// triggered it, else the scan's owner. Never sent to a sensor.
	stampRunAuthority(runContext, sc, triggeredBy, true)
	// Resolve the targets server-side (direct targets + asset-group members,
	// minus scope exclusions) and carry them to the step commands; sensors do
	// not resolve asset groups, so without this a group scan scans nothing.
	// The targets are seeds of every step and a step does not gate its
	// seeds again, so a workflow whose every step is passive gets the
	// passive gate here, as its steps' derived targets do (hop router).
	resolved, err := s.resolveScanTargets(s.withScanPlacement(withPassiveRun(ctx, stepsPassiveOnly(steps)), sc, workflowTools(steps)...), sc)
	if err != nil {
		return nil, err
	}
	if err := recordResolvedTargets(sc, resolved, runContext); err != nil {
		return nil, err
	}
	// Program rules (RFC-065 §12): conflicting programs, or outside a
	// program's testing windows, refuse the run.
	if err := s.refuseProgramRulesFor(ctx, sc.TenantID, resolved.Targets, scanEnumerates(sc)); err != nil {
		return nil, err
	}
	s.planRolloverFirst(ctx, sc, triggerType, resolved, runContext)
	targets := resolved.Targets
	zones, err := s.loadZones(ctx, sc.TenantID)
	if err != nil {
		return nil, err
	}
	if _, err := selectedZone(sc, zones); err != nil {
		return nil, err // pinned to a deleted zone: fail closed
	}
	var wfPlan *zonePlan
	if len(zones) > 0 {
		routing, err := s.routeForScan(ctx, sc, zones, targets)
		if err != nil {
			return nil, err
		}
		if groups, uncovered := workflowZoneGroups(routing); len(groups) > 1 {
			// Targets in several zone groups: one child run per zone
			// (zone_split.go), never a refusal.
			return s.triggerZoneSplit(ctx, workflowRunInput{
				sc: sc, template: template, steps: steps, skips: skips, triggerType: triggerType,
				triggeredBy: triggeredBy, runContext: runContext, resolved: resolved,
				retryAttempt: retryAttempt, scheduledFor: scheduledFor,
			}, routing, groups, uncovered)
		}
		// One zone group: the run stays inside it; see routeWorkflowTargets.
		if targets, wfPlan, err = s.routeWorkflowTargets(sc, routing, runContext); err != nil {
			return nil, err
		}
	}
	in := workflowRunInput{
		sc: sc, template: template, steps: steps, skips: skips, triggerType: triggerType,
		triggeredBy: triggeredBy, runContext: runContext, resolved: resolved, targets: targets, plan: wfPlan,
		retryAttempt: retryAttempt, scheduledFor: scheduledFor,
	}
	if err := s.admitWorkflowRun(ctx, &in); err != nil {
		return nil, err
	}
	return s.startWorkflowRun(ctx, &in)
}

// workflowRunInput is one workflow run to start: a whole scan's, or one zone
// child of a split (parent set).
type workflowRunInput struct {
	sc           *scan.Scan
	template     *scanworkflow.Workflow
	steps        []*scanworkflow.Step
	skips        map[string]StepSkip
	triggerType  scanworkflow.TriggerType
	triggeredBy  string
	runContext   map[string]any
	resolved     *resolvedTargets
	targets      []string
	plan         *zonePlan
	retryAttempt int
	scheduledFor *time.Time
	// parent is the split run this run is a zone child of (nil: none).
	parent *scanrun.Run
}

// admitWorkflowRun runs the checks of one run before anything is created:
// it records the run's targets and routing (workflowRunZone) and applies
// the scan windows of the run's zone.
func (s *Service) admitWorkflowRun(ctx context.Context, in *workflowRunInput) error {
	recordSkipGroups(in.runContext, skipGroups(maxRunSkipSamples, nil, in.resolved, nil, in.plan))
	runZone, err := s.workflowRunZone(ctx, in.sc, in.targets, in.runContext)
	if err != nil {
		return err
	}
	// Scan windows (windows.go): never-opening targets refuse the run, a
	// scheduled run with nothing open is deferred.
	return s.checkWindows(ctx, in.sc, in.triggerType, in.triggeredBy, in.targets, oneZone(runZone), workflowTier(in.steps), in.runContext)
}

// startWorkflowRun creates an admitted workflow run, its step runs, and
// schedules its first steps.
func (s *Service) startWorkflowRun(ctx context.Context, in *workflowRunInput) (*scanrun.Run, error) {
	sc, template, steps := in.sc, in.template, in.steps
	s.expectScopeRecord(in.runContext)
	run, err := scanrun.NewRun(template.ID, sc.TenantID, nil, in.triggerType, in.triggeredBy, in.runContext)
	if err != nil {
		return nil, fmt.Errorf("failed to create scan run: %w", err)
	}
	run.SetTotalSteps(len(steps))
	pinned := *template
	pinned.Steps = steps
	if err := scanrun.PinWorkflow(ctx, s.workflowVersions, run, &pinned); err != nil {
		return nil, err
	}
	run.RetryAttempt = in.retryAttempt
	run.ScanID = &sc.ID // Link run to scan for concurrent limit tracking
	if in.parent != nil {
		// A zone child: the parent holds the schedule occurrence and counts
		// against the concurrency limits.
		run.ParentRunID = &in.parent.ID
	} else {
		run.ScheduledFor = in.scheduledFor
	}
	if sc.ProfileID != nil {
		run.ScanProfileID = sc.ProfileID // Propagate scan profile for quality gate evaluation
	}

	// Atomically check concurrent limits and create run to prevent race conditions
	if err := s.runRepo.CreateRunIfUnderLimit(ctx, run, MaxConcurrentRunsPerScan, MaxConcurrentRunsPerTenant); err != nil {
		return nil, err // Error already includes proper domain error for limit exceeded
	}
	// A zone child records its own targets; what was left out is on the
	// parent.
	record := scopedom.RunTargets{Targets: in.targets}
	if in.parent == nil {
		record = runTargets(sc, in.targets, in.resolved, in.plan)
	}
	s.recordScopeSnapshot(ctx, run, record)

	// Create step runs
	for _, step := range steps {
		stepRun := scanrun.NewStepRunForStep(run.ID, step)
		if skip, ok := in.skips[step.StepKey]; ok {
			// Nothing here runs it: skipped with the reason, never queued.
			stepRun.SkipWithCode(skip.Reason, skip.Code)
		}
		if err := s.stepRunRepo.Create(ctx, stepRun); err != nil {
			s.logger.Warn("failed to create step run", "error", err)
		}
		run.AddStepRun(stepRun)
	}

	// Start the run
	run.Start()
	if err := s.runRepo.Update(ctx, run); err != nil {
		s.logger.Warn("failed to update run status", "error", err)
	}

	// Schedule first runnable steps
	if err := s.scheduleWorkflowSteps(ctx, run, steps, template.Settings.MaxParallelSteps); err != nil {
		var de *shared.DomainError
		if errors.As(err, &de) && de.Code == codeWorkflowCannotStart {
			return nil, afterRunCreated(err) // the run is already failed with the reason
		}
		s.logger.Warn("failed to schedule workflow steps", "error", err)
	}

	return run, nil
}

// workflowRunZone records the targets of the run and returns the zone it
// was routed to, or nil when it
// was not: then the scan's sensor preference decides, with the checks a
// single scan gets; the workflow's own preference does not (research/62
// SG-11). Every step of the run follows this decision.
func (s *Service) workflowRunZone(ctx context.Context, sc *scan.Scan, targets []string, runContext map[string]any) (*shared.ID, error) {
	if len(targets) > 0 {
		runContext["targets"] = targets
	}
	if zid := scanrun.ScanZoneFromContext(runContext); zid != nil {
		return zid, nil
	}
	routing, err := s.decideWorkflowRouting(ctx, sc, targets)
	if err != nil {
		return nil, err
	}
	routing.record(runContext)
	return nil, nil
}

// QuickScanTemplateID is the system template ID for quick/single scans.
// This template is created during database migration/seed.
const QuickScanTemplateID = "00000000-0000-0000-0000-000000000001"

// triggerSingleScan triggers a single scanner execution.
func (s *Service) triggerSingleScan(ctx context.Context, sc *scan.Scan, triggerType scanworkflow.TriggerType, triggeredBy string, runContext map[string]any, retryAttempt int, scheduledFor *time.Time) (*scanrun.Run, error) {
	// Build context
	if runContext == nil {
		runContext = make(map[string]any)
	}
	runContext["scan_id"] = sc.ID.String()
	runContext["asset_group_id"] = sc.AssetGroupID.String()
	recordSkippedTargets(sc, runContext)
	runContext["scanner_name"] = sc.ScannerName
	runContext[RunContextKeyIntensity] = string(sc.EffectiveIntensity())
	runContext[scanrun.RunContextKeyDepth] = string(sc.EffectiveDepth())
	setRunStepParams(runContext, sc)
	runContext["scanner_config"] = sc.ScannerConfig
	if sc.TargetOptions.EffectiveCIDRMode() == scan.CIDRModeLiveness {
		runContext[RunContextKeyCIDRMode] = string(scan.CIDRModeLiveness)
	} else {
		delete(runContext, RunContextKeyCIDRMode)
	}
	runContext["targets_per_job"] = sc.TargetsPerJob
	runContext["tenant_runner_only"] = sc.RunOnTenantRunner
	stampRunAuthority(runContext, sc, triggeredBy, false)

	// Smart filtering: filter assets based on scanner compatibility
	filteringResult, err := s.filterAssetsForSingleScan(ctx, sc)
	if err != nil {
		s.logger.Warn("failed to filter assets, proceeding without filtering", "error", err, "scan_id", sc.ID.String())
	} else if filteringResult != nil {
		runContext["filtering_result"] = filteringResult
		if filteringResult.WasFiltered {
			s.logger.Info("smart filtering applied",
				"scan_id", sc.ID.String(),
				"scanner", sc.ScannerName,
				"total", filteringResult.TotalAssets,
				"scanned", filteringResult.ScannedAssets,
				"skipped", filteringResult.SkippedAssets,
				"compatibility_percent", filteringResult.CompatibilityPercent)
		}
	}

	// Resolve what this run actually scans, server-side: direct targets plus
	// asset-group members, minus scope exclusions (fail closed).
	resolved, err := s.resolveScanTargets(ctx, sc)
	if err != nil {
		return nil, err
	}
	// Resolve before active: an active scanner skips the names without
	// recent resolution evidence (resolve_evidence.go).
	if stage.ProbeTier(sc.ScannerName) > stage.TierPassive {
		if err := s.dropStaleRunNames(ctx, sc, resolved, runContext); err != nil {
			return nil, err
		}
	}
	if err := recordResolvedTargets(sc, resolved, runContext); err != nil {
		return nil, err
	}
	// Program rules (RFC-065 §12): conflicting programs, or outside a
	// program's testing windows, refuse the run.
	if err := s.refuseProgramRulesFor(ctx, sc.TenantID, resolved.Targets, scanEnumerates(sc)); err != nil {
		return nil, err
	}
	// Path discovery: the organization's switch and the shared gate.
	if err := s.refusePathDiscovery(ctx, sc, resolved.Targets); err != nil {
		return nil, err
	}
	s.planRolloverFirst(ctx, sc, triggerType, resolved, runContext)

	// A connector scan (RFC-047) is one command for the connector's sensor;
	// the sensor's zone routing and platform routing below do not apply.
	if _, connector := s.isConnectorScanner(ctx, sc.TenantID, sc.ScannerName); connector {
		return s.triggerConnectorScan(ctx, sc, resolved, triggerType, triggeredBy, runContext, retryAttempt, scheduledFor)
	}

	// Scan zones (RFC-023): once the tenant has zones, a network scanner's
	// targets are routed to the narrowest zone, batched, and pinned to a
	// healthy sensor of that zone. Without zones nothing below changes.
	zones, err := s.loadZones(ctx, sc.TenantID)
	if err != nil {
		return nil, err
	}
	if _, err := selectedZone(sc, zones); err != nil {
		return nil, err // pinned to a deleted zone: fail closed
	}
	var plan *zonePlan
	// A passive coverage run of public names (coverageZoneGroup) is not
	// zone-routed: it sends no traffic to its targets.
	if len(zones) > 0 && !zoneRoutingSkipped(ctx) && s.toolReachesNetwork(ctx, sc.TenantID, sc.ScannerName) {
		if plan, err = s.planZoneDispatch(ctx, sc, zones, resolved.Targets); err != nil {
			return nil, err
		}
		if err := recordZonePlan(plan, runContext); err != nil {
			return nil, err
		}
	}
	recordSkipGroups(runContext, skipGroups(maxRunSkipSamples, nil, resolved, resolved.NotResolving, plan))

	// Decide platform vs tenant sensors now, before any run or command
	// exists: an explicit 'platform' preference that cannot be honored
	// refuses the trigger instead of quietly becoming a tenant job (RFC-023
	// D14). The decision is recorded in the run.
	routing, err := s.decideSensorRouting(ctx, sc, resolved.Targets, plan)
	if err != nil {
		return nil, err
	}
	routing.record(runContext)

	// Targets for the tenant's sensors outside any zone go only where a
	// sensor's reported local policy accepts them (research/25 §3.6).
	if !routing.usePlatform() {
		if err := s.applyUnzonedPreflight(ctx, sc, plan, resolved.Targets, runContext); err != nil {
			return nil, err
		}
	}

	// Outside zones too, a scanner that reads one target per job gets one
	// command per target, not one command that scans only the first; a
	// list scanner gets commands of the scan's targets_per_job.
	if plan == nil {
		if plan, err = unzonedJobPlan(sc, resolved.Targets); err != nil {
			return nil, err
		}
		if plan != nil {
			recordUnzonedJobPlan(plan, runContext)
		}
	}

	if err := s.checkWindows(ctx, sc, triggerType, triggeredBy, resolved.Targets, planZoneOf(plan), singleScanTier(sc), runContext); err != nil {
		return nil, err
	}

	// Use the system quick scan template for tracking
	quickScanTemplateID, _ := shared.IDFromString(QuickScanTemplateID)

	// Create a scan run using the system template
	s.expectScopeRecord(runContext)
	run, err := scanrun.NewRun(quickScanTemplateID, sc.TenantID, nil, triggerType, triggeredBy, runContext)
	if err != nil {
		return nil, fmt.Errorf("failed to create run: %w", err)
	}
	run.SetTotalSteps(1)
	run.RetryAttempt = retryAttempt
	run.ScheduledFor = scheduledFor
	run.Start()
	run.ScanID = &sc.ID // Link run to scan for concurrent limit tracking
	if sc.ProfileID != nil {
		run.ScanProfileID = sc.ProfileID // Propagate scan profile for quality gate evaluation
	}

	// Atomically check concurrent limits and create run to prevent race conditions
	if err := s.runRepo.CreateRunIfUnderLimit(ctx, run, MaxConcurrentRunsPerScan, MaxConcurrentRunsPerTenant); err != nil {
		return nil, err // Error already includes proper domain error for limit exceeded
	}
	s.recordScopeSnapshot(ctx, run, runTargets(sc, resolved.Targets, resolved, plan))

	// A single scan still needs a step run. The completion machinery
	// (OnStepCompleted / OnStepFailed) works by looking the step up on the run
	// by step_key; a run with no step rows can never be advanced, so before
	// this it could only ever end by being reaped as a timeout — including when
	// the scanner had reported a real, specific error. It is stored with the
	// commands, in one transaction.
	stepRun := s.newSingleScanStepRun(ctx, run)

	// Create the command(s) for the scanner
	if plan != nil {
		err = s.createZoneCommands(ctx, sc, run, stepRun, plan, routing.usePlatform())
	} else {
		err = s.createScannerCommand(ctx, sc, run, stepRun, resolved.Targets, routing.usePlatform())
	}
	if err != nil {
		run.Fail("Failed to create command: " + err.Error())
		cmdErr := fmt.Errorf("failed to create scanner command: %w", err)
		if updErr := s.runRepo.Update(ctx, run); updErr != nil {
			cmdErr = errors.Join(cmdErr, fmt.Errorf("mark run failed: %w", updErr))
		}
		return nil, afterRunCreated(cmdErr)
	}
	if stepRun != nil {
		run.AddStepRun(stepRun)
	}

	return run, nil
}

// newSingleScanStepRun builds the one step run that tracks a single-scanner
// execution, from the quick-scan template's seeded step. It is stored with
// the run's commands (storeRunCommands).
//
// Returns nil when the step cannot be resolved. That is not fatal — the
// scan itself still dispatches — but the run then has no step to complete,
// so it falls back to being reaped by MarkTimedOutRuns. The warning is the
// signal that the seeded template is missing.
func (s *Service) newSingleScanStepRun(ctx context.Context, run *scanrun.Run) *scanrun.StepRun {
	steps, err := s.stepRepo.GetByScanWorkflowID(ctx, run.ScanWorkflowID)
	if err != nil || len(steps) == 0 {
		s.logger.Warn("quick scan template has no steps; run cannot report completion",
			"run_id", run.ID.String(), "scan_workflow_id", run.ScanWorkflowID.String(), "error", err)
		return nil
	}

	// steps[0] is the lowest step_order: GetByScanWorkflowID sorts ASC. A single
	// scan dispatches one scanner command, so one step run is what completion
	// is measured against — matching the SetTotalSteps(1) above.
	return scanrun.NewStepRunForStep(run.ID, steps[0])
}

// scheduleWorkflowSteps starts a new workflow run: every step without
// dependencies whose condition holds is queued, up to the template's parallel
// limit (the scan run service starts the rest as dependencies succeed).
//
// It used to queue only steps with step_order == 1: a workflow whose
// independent steps had other orders ran them one after another, a workflow
// numbered from 0 or 2 never started at all (and hung until the run timeout),
// and step conditions were ignored for the first step.
func (s *Service) scheduleWorkflowSteps(ctx context.Context, run *scanrun.Run, steps []*scanworkflow.Step, maxParallel int) error {
	if maxParallel <= 0 {
		maxParallel = 3
	}
	queued, roots, aboveIntensity := 0, 0, 0
	// A first step that cannot be queued (no tool, incompatible targets, no
	// sensor for the tool...) is failed with its reason by the queuer; the
	// other first steps still start. The run is then re-evaluated at once, so
	// a run in which nothing can start fails now, with that reason, instead
	// of staying "running" until its deadline.
	var queueErr error
	settled := false
	for _, step := range steps { // sorted by step_order
		if len(step.DependsOn) > 0 {
			continue
		}
		roots++
		if sr := run.GetStepRun(step.StepKey); sr != nil && !sr.IsPending() {
			// Skipped at trigger (no tool or sensor runs it): the run is
			// advanced so the steps after it settle or start.
			settled = true
			continue
		}
		if !step.ConditionMet(run) {
			s.skipWorkflowStep(ctx, run, step, step.ConditionSkipReason())
			continue
		}
		if reason := IntensitySkipReason(run, step); reason != "" {
			s.skipWorkflowStep(ctx, run, step, reason)
			aboveIntensity++
			continue
		}
		if reason := DepthSkipReason(run, step); reason != "" {
			s.skipWorkflowStep(ctx, run, step, reason)
			aboveIntensity++
			continue
		}
		if queued >= maxParallel {
			continue // started by the scan run service as slots free up
		}
		if s.stepQueuer == nil {
			return ErrStepQueuerUnavailable
		}
		if err := s.stepQueuer.QueueRunStep(ctx, run, step); errors.Is(err, ErrStepSettled) {
			settled = true
			continue
		} else if err != nil {
			s.logger.Warn("a first step of the workflow could not be queued",
				"run_id", run.ID.String(), "step_key", logger.SanitizeValue(oneLine(step.StepKey)), "error", logger.SanitizeError(err))
			if queueErr == nil {
				queueErr = err
			}
			continue
		}
		queued++
	}
	if queueErr != nil || settled {
		if advancer, ok := s.stepQueuer.(RunAdvancer); ok {
			if err := advancer.AdvanceRun(ctx, run); err != nil {
				s.logger.Error("failed to settle a run whose first step could not be queued",
					"run_id", run.ID.String(), "error", err)
			}
		}
		return nil
	}
	if queued == 0 {
		msg := "workflow has no step without dependencies; nothing can start"
		switch {
		case aboveIntensity > 0:
			msg = "no step started: every first step either probes above this scan's intensity, runs only at a deeper depth, or its condition was false"
		case roots > 0:
			msg = "no step started: the condition of every first step was false"
		}
		run.Fail(msg)
		if err := s.runRepo.UpdateStatus(ctx, run.TenantID, run.ID, scanrun.RunStatusFailed, msg); err != nil {
			s.logger.Warn("failed to fail a run that cannot start", "run_id", run.ID.String(), "error", err)
		}
		return shared.NewDomainError(codeWorkflowCannotStart, msg, shared.ErrValidation)
	}
	return nil
}

// codeWorkflowCannotStart: a workflow run in which no step can start.
const codeWorkflowCannotStart = "WORKFLOW_CANNOT_START"

// skipWorkflowStep marks a step run skipped at trigger time.
func (s *Service) skipWorkflowStep(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step, reason string) {
	stepRuns, err := s.stepRunRepo.GetByScanRunID(ctx, run.ID)
	if err != nil {
		s.logger.Warn("failed to load step runs", "run_id", run.ID.String(), "error", err)
		return
	}
	for _, sr := range stepRuns {
		if sr.StepID == step.ID {
			sr.Skip(reason)
			if err := s.stepRunRepo.Update(ctx, sr); err != nil {
				s.logger.Warn("failed to skip step run", "step_key", step.StepKey, "error", err)
			}
			if inRun := run.GetStepRun(step.StepKey); inRun != nil {
				inRun.Skip(reason)
			}
			return
		}
	}
}

// EmbeddedTemplate represents a template embedded in scan command payload.
// This is the format sent to sensors for custom templates.
type EmbeddedTemplate struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	TemplateType string `json:"template_type"`
	Content      string `json:"content"`      // Base64 encoded content
	ContentHash  string `json:"content_hash"` // SHA256 hash for verification
}

// createScannerCommand creates a command for a single scanner execution.
// Uses SensorSelector to determine whether to use tenant or platform sensors.
//
// stepRun may be nil — see newSingleScanStepRun. When it is present the
// payload carries the keys the command handler needs to report the step back
// (`scan_run_id`, `step_key`, `scan_run_step_id`); `run_id` is kept because the
// sensor SDK reads it.
func (s *Service) createScannerCommand(ctx context.Context, sc *scan.Scan, run *scanrun.Run, stepRun *scanrun.StepRun, targets []string, usePlatform bool) error {
	rs := ruleSourcesOfRun(run.Context)
	templates, err := s.customTemplatesFor(ctx, sc, rs)
	if err != nil {
		return err
	}
	payloadMap := s.scannerPayload(sc, run, stepRun, sc.ScannerConfig, run.Context, targets, templates)
	withRuleSources(payloadMap, rs)
	if err := s.attachJobExclusions(ctx, sc.TenantID, payloadMap, targets); err != nil {
		return err
	}
	payload, _ := json.Marshal(payloadMap)

	cmd, err := command.NewCommand(sc.TenantID, command.CommandTypeScan, CommandPriorityOf(run), payload)
	if err != nil {
		return err
	}
	cmd.DispatchGate = scanDispatchGate(ctx, sc, run)
	holdNoHostsWhenPassive(cmd, sc)
	if stepRun != nil {
		// The step settles with the last command carrying its id (a
		// follow-up of unfinished targets included).
		cmd.SetStepRunID(stepRun.ID)
	}

	// usePlatform was decided before the run was created (decideSensorRouting).
	if usePlatform {
		// Calculate initial queue priority based on command priority
		initialPriority := s.calculateInitialPriority(cmd.Priority)
		if err := cmd.SetPlatformJob(initialPriority); err != nil {
			return err
		}
		if err := s.stampInstanceZone(ctx, cmd, targets); err != nil {
			return err
		}
	}

	// The step run is stored with the command, queued on it, so the step
	// never stays 'pending' after the command was dispatched.
	if err := s.storeRunCommands(ctx, sc.TenantID, stepRun, []*command.Command{cmd}); err != nil {
		return err
	}
	if usePlatform {
		s.observeSharedTargets(ctx, sc.TenantID, targets)
	}
	return nil
}

// scannerPayload builds the payload of a single-scanner command.
func (s *Service) scannerPayload(
	sc *scan.Scan, run *scanrun.Run, stepRun *scanrun.StepRun,
	scannerConfig map[string]any, runContext map[string]any,
	targets []string, templates []EmbeddedTemplate,
) map[string]any {
	// A "targets" list in the scan's settings (older scans stored a quick
	// scan's typed targets there) becomes the job's gated targets: as typed
	// it would carry what the gate left out, excluded names and whole ranges
	// included.
	if len(targets) > 0 {
		scannerConfig = batchScannerConfig(scannerConfig, targets)
	} else {
		scannerConfig = withoutTargetKeys(scannerConfig)
	}
	// The platform decides the port set of a single-tool port scan that
	// names none (coverage runs included): stage.DefaultTopPorts.
	if stg, ok := stage.ForStep(sc.ScannerName, nil); ok {
		if c := stg.DefaultPortSet(sc.ScannerName, scannerConfig); c != nil {
			scannerConfig = c
		}
	}
	payloadMap := map[string]any{
		"run_id":          run.ID.String(),
		"scan_id":         sc.ID.String(),
		"scanner_name":    sc.ScannerName,
		"scanner_config":  scannerConfig,
		"asset_group_id":  sc.AssetGroupID.String(),
		"targets_per_job": sc.TargetsPerJob,
		"context":         StepRunContext(runContext, nil),
		// The sensor SDK (ScanCommandPayload) reads `scanner`, `config` and a
		// single `target`, not `scanner_name`/`scanner_config` — send both sets
		// so the command dispatches correctly (contract drift previously left
		// the sensor with an empty scanner: "scanner not found").
		"scanner": sc.ScannerName,
		"config":  scannerConfig,
	}
	if c := withWildcardFilter(sc.ScannerName, scannerConfig); c != nil {
		payloadMap["config"] = c
	}
	// A path discovery job names its capability: ingest stores its
	// endpoints as guessed from it, and the web job guard gives it the
	// strict web scope.
	if stg, ok := stage.ForStep(sc.ScannerName, nil); ok && stg.Key == stage.EnumerateWebPaths {
		payloadMap[PayloadKeyCapability] = stg.ID()
	}
	// The command handler reads `scan_run_id` + `step_key` to route a
	// finished command back into the scan workflow; a payload carrying only `run_id`
	// is silently treated as "not a scan workflow command" and the run is never
	// advanced, completed, or failed.
	if stepRun != nil {
		payloadMap[scanrun.PayloadKeyScanRunID] = run.ID.String()
		payloadMap[scanrun.PayloadKeyStepKey] = stepRun.StepKey
		payloadMap[scanrun.PayloadKeyStepRunID] = stepRun.ID.String()
	}
	applyTargetsToPayload(payloadMap, sc.ScannerName, targets)
	if len(templates) > 0 {
		payloadMap["custom_templates"] = templates
	}
	withRunDeadline(payloadMap, run)
	withOutcomeRevision(payloadMap)
	withWordlistRequests(payloadMap, sc.ScannerName)
	return payloadMap
}

// withoutTargetKeys returns cfg without "target" and "targets" (a copy;
// cfg is not changed). nil stays nil.
func withoutTargetKeys(cfg map[string]any) map[string]any {
	if cfg == nil {
		return nil
	}
	_, a := cfg["targets"]
	_, b := cfg["target"]
	if !a && !b {
		return cfg
	}
	out := make(map[string]any, len(cfg))
	for k, v := range cfg {
		if k != "targets" && k != "target" {
			out[k] = v
		}
	}
	return out
}

// resolveCustomTemplates resolves custom templates from scanner_config.
// Uses lazy sync: checks if template sources need sync and syncs them on-demand.
func (s *Service) resolveCustomTemplates(ctx context.Context, sc *scan.Scan) ([]EmbeddedTemplate, error) {
	if s.scannerTemplateRepo == nil {
		return nil, nil
	}

	// Check if scanner_config has custom_template_ids
	templateIDsRaw, ok := sc.ScannerConfig["custom_template_ids"]
	if !ok {
		return nil, nil
	}

	// Parse template IDs
	var templateIDs []string
	switch v := templateIDsRaw.(type) {
	case []string:
		templateIDs = v
	case []any:
		for _, id := range v {
			if str, ok := id.(string); ok {
				templateIDs = append(templateIDs, str)
			}
		}
	default:
		return nil, nil
	}

	if len(templateIDs) == 0 {
		return nil, nil
	}

	// Convert to shared.ID: an id that is not one is a template that
	// cannot be found (fail closed, never skipped).
	ids := make([]shared.ID, 0, len(templateIDs))
	var missing, unusable []string
	for _, idStr := range templateIDs {
		id, err := shared.IDFromString(idStr)
		if err != nil {
			missing = append(missing, idStr)
			continue
		}
		ids = append(ids, id)
	}

	// Fetch templates from database, in the scan's organization only: an id
	// of another organization's template is simply not found.
	templates, err := s.scannerTemplateRepo.ListByIDs(ctx, sc.TenantID, ids)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch templates: %w", err)
	}
	found := make(map[string]bool, len(templates))
	for _, tpl := range templates {
		found[tpl.ID.String()] = true
	}
	for _, id := range ids {
		if !found[id.String()] {
			missing = append(missing, id.String())
		}
	}

	// Convert to embedded format
	embedded := make([]EmbeddedTemplate, 0, len(templates))
	for _, tpl := range templates {
		// Only active templates run; a named one that is not is an error.
		if !tpl.TenantID.Equals(sc.TenantID) {
			missing = append(missing, tpl.ID.String())
			continue
		}
		if !tpl.Status.IsUsable() {
			unusable = append(unusable, tpl.Name)
			continue
		}

		embedded = append(embedded, EmbeddedTemplate{
			ID:           tpl.ID.String(),
			Name:         tpl.Name,
			TemplateType: string(tpl.TemplateType),
			Content:      base64.StdEncoding.EncodeToString(tpl.Content), // Base64 encode for safe JSON transport
			ContentHash:  tpl.ContentHash,
		})
	}
	if len(missing) > 0 || len(unusable) > 0 {
		return nil, unresolvedTemplatesError(missing, unusable)
	}

	return embedded, nil
}

const (
	sensorRoutingTenant   = scanrun.SensorRoutingTenant
	sensorRoutingPlatform = scanrun.SensorRoutingPlatform
	sensorRoutingAuto     = scanrun.SensorRoutingAuto

	runContextKeySensorRouting = scanrun.RunContextKeySensorRouting
)

// sensorRouting is the trigger-time decision between tenant and shared
// platform sensors, and why.
type sensorRouting struct {
	Routing string // sensorRoutingTenant or sensorRoutingPlatform
	Warning string // set when the decision was not the one asked for
}

func (r sensorRouting) usePlatform() bool { return r.Routing == sensorRoutingPlatform }

// record writes the decision into the run context (shown as the run's
// dispatch.sensor_routing, with any warning in dispatch.warnings).
func (r sensorRouting) record(runContext map[string]any) {
	runContext[runContextKeySensorRouting] = r.Routing
	if r.Warning == "" {
		return
	}
	warnings, _ := runContext["dispatch_warnings"].([]string)
	runContext["dispatch_warnings"] = append(warnings, r.Warning)
}

// decideSensorRouting decides once, before the run is created, whether the
// scan's commands go to shared platform sensors. Nothing falls back silently
// (RFC-023 D14): an explicit 'platform' preference that cannot be honored —
// internal targets, asset groups, or a tenant without platform access — is
// returned as a validation error and the trigger is refused. In 'auto' mode
// a failed sensor lookup keeps the job on tenant sensors (where auto mode
// starts anyway) and says so in the run.
//
// With a zone plan only the unzoned batches can go to platform sensors; zoned
// targets stay on their zone's sensors, so an explicit 'platform' preference
// with any zoned target is refused as well.
func (s *Service) decideSensorRouting(ctx context.Context, sc *scan.Scan, targets []string, plan *zonePlan) (sensorRouting, error) {
	if plan != nil {
		targets = targets[:0:0]
		for _, b := range plan.Batches {
			if b.Zone != nil {
				if sc.SensorPreference == scan.SensorPreferencePlatform {
					return sensorRouting{}, shared.NewDomainError("PLATFORM_SENSOR_REFUSED", fmt.Sprintf(
						"sensor_preference is 'platform', but target(s) of this scan are inside scan zone %q and are scanned only by that zone's sensors; set sensor_preference to 'tenant' or 'auto'",
						b.Zone.Name), shared.ErrValidation)
				}
				continue
			}
			targets = append(targets, b.Targets...)
		}
	}
	usePlatform, err := s.shouldUsePlatformSensor(ctx, sc, targets)
	if err != nil {
		if sc.SensorPreference == scan.SensorPreferencePlatform {
			return sensorRouting{}, err
		}
		s.logger.Warn("sensor selection failed; job queued for tenant sensors",
			"error", logger.SanitizeError(err), "scan_id", sc.ID.String())
		return sensorRouting{
			Routing: sensorRoutingTenant,
			Warning: "sensor selection failed; the job is queued for tenant sensors only",
		}, nil
	}
	if usePlatform {
		return sensorRouting{Routing: sensorRoutingPlatform}, nil
	}
	return sensorRouting{Routing: sensorRoutingTenant}, nil
}

// decideWorkflowRouting is decideSensorRouting for a workflow scan, whose
// steps use different tools. 'platform' is checked and refused exactly as
// for a single scan. In 'auto' mode the run may reach platform sensors only
// when nothing in it is internal, every target is proven where the operator
// requires it and the tenant may use them; each step then goes there only
// when no tenant sensor has its tool. Otherwise the run stays on the
// tenant's sensors.
func (s *Service) decideWorkflowRouting(ctx context.Context, sc *scan.Scan, targets []string) (sensorRouting, error) {
	switch {
	case sc.RunOnTenantRunner || sc.SensorPreference == scan.SensorPreferenceTenant:
		return sensorRouting{Routing: sensorRoutingTenant}, nil
	case sc.SensorPreference == scan.SensorPreferencePlatform:
		return s.decideSensorRouting(ctx, sc, targets, nil)
	}
	if s.sensorSelector == nil {
		return sensorRouting{Routing: sensorRoutingTenant}, nil
	}
	refusal, err := s.platformTargetRefusal(ctx, sc.TenantID, targets, sc.TargetsInventory())
	if err != nil {
		s.logger.Warn("shared sensor target check failed; run kept on tenant sensors",
			"error", err, "scan_id", sc.ID.String())
		return sensorRouting{Routing: sensorRoutingTenant,
			Warning: "target proof lookup failed; the run is queued for tenant sensors only"}, nil
	}
	// The targets pass, the tenant may use shared sensors and is within
	// today's limit: each step decides (auto); otherwise the run stays on
	// the tenant's sensors.
	if refusal == nil && s.mayUseShared(ctx, sc.TenantID) {
		return sensorRouting{Routing: sensorRoutingAuto}, nil
	}
	return sensorRouting{Routing: sensorRoutingTenant}, nil
}

// mayUseShared reports whether the tenant may send one more scan to shared
// sensors now: access allowed and within today's limit.
func (s *Service) mayUseShared(ctx context.Context, tenantID shared.ID) bool {
	if canUse, _ := s.sensorSelector.CanUsePlatformSensors(ctx, tenantID); !canUse {
		return false
	}
	return s.sharedLimitRefusal(ctx, tenantID) == nil
}

// platformTargetRefusal is the one target check for shared platform
// sensors, used by the scan trigger and by every workflow step dispatch
// (PlatformTargetRefusal):
//   - never asset groups or internal targets (RFC-023 D14);
//   - with the operator's proof requirement, every target at or under a
//     verified domain of the tenant (RFC-054 §8.1), because platform sensors
//     probe from the platform's own addresses;
//   - never bug-bounty program targets, in any proof mode (RFC-065 §8).
//
// refusal is the validation error naming the first rule that fails (nil
// when the targets may go to shared sensors); err is a failed lookup, which
// callers treat as a refusal (fail closed).
func (s *Service) platformTargetRefusal(ctx context.Context, tenantID shared.ID, targets []string, assetGroup bool) (refusal, err error) {
	return s.sharedTargetRefusal(ctx, tenantID, targets, assetGroup, false)
}

// sharedTargetRefusal is platformTargetRefusal; with allowZone (a single
// scan at the trigger) internal targets pass when one instance scan zone
// assigned to the organization contains them all (instance_zones.go).
func (s *Service) sharedTargetRefusal(ctx context.Context, tenantID shared.ID, targets []string, assetGroup, allowZone bool) (refusal, err error) {
	if assetGroup || (hasInternalTarget(targets) && !allowZone) {
		return shared.NewDomainError(codePlatformRefused,
			"shared platform sensors never scan asset groups, assets chosen by tag or filter, or internal targets; scan them on your own sensors, or scan only public targets",
			shared.ErrValidation), nil
	}
	if hasInternalTarget(targets) {
		if refusal, err := s.zoneRefusal(ctx, tenantID, targets); refusal != nil || err != nil {
			return refusal, err
		}
	}
	// A name that resolves inside is an internal target too. The resolved
	// addresses are not named: on a multi-tenant install they may come from
	// the platform's own DNS.
	resolvesInside, err := s.namesResolvingInternal(ctx, targets)
	if errors.Is(err, errTooManyNames) {
		return shared.NewDomainError(codePlatformRefused,
			fmt.Sprintf("shared platform sensors check every host name first, and this job has more than %d; scan it on your own sensors or split it", maxSharedNameLookups),
			shared.ErrValidation), nil
	}
	if err != nil {
		return nil, err
	}
	if len(resolvesInside) > 0 {
		listed := resolvesInside[:min(len(resolvesInside), maxListedRefusals)]
		msg := "shared platform sensors never scan internal targets, and these names resolve to internal addresses: " + strings.Join(listed, ", ")
		if len(resolvesInside) > len(listed) {
			msg += fmt.Sprintf(" and %d more", len(resolvesInside)-len(listed))
		}
		return shared.NewDomainError(codePlatformRefused, msg, shared.ErrValidation), nil
	}
	if s.platformNeedsProof(ctx) {
		unproven, err := s.unverified(ctx, tenantID, targets)
		if err != nil {
			return nil, err
		}
		if refusal := proofError("platform sensors probe only verified domains", unproven); refusal != nil {
			return refusal, nil
		}
	}
	programOnly, err := s.programOnly(ctx, tenantID, targets)
	if err != nil {
		return nil, err
	}
	return programRefusal(programOnly), nil
}

// PlatformTargetRefusal is platformTargetRefusal for a workflow step about
// to be queued for shared sensors: nil only when every target of the step
// may go there. A failed lookup is returned as the error (fail closed).
func (s *Service) PlatformTargetRefusal(ctx context.Context, tenantID shared.ID, targets []string, assetGroup bool) error {
	refusal, err := s.platformTargetRefusal(ctx, tenantID, targets, assetGroup)
	if err != nil {
		return err
	}
	return refusal
}

// shouldUsePlatformSensor determines whether to route this scan to shared
// platform sensors. Shared infrastructure must never receive a tenant's
// internal targets or asset groups, and is only used when the tenant may use
// it: in auto mode a busy tenant fleet means the job waits for a tenant sensor,
// it is not silently moved to shared sensors (RFC-023 D14).
func (s *Service) shouldUsePlatformSensor(ctx context.Context, sc *scan.Scan, targets []string) (bool, error) {
	// If explicitly set to tenant only, never use platform
	if sc.RunOnTenantRunner || sc.SensorPreference == scan.SensorPreferenceTenant {
		return false, nil
	}
	refusal, err := s.sharedTargetRefusal(ctx, sc.TenantID, targets, sc.TargetsInventory(), true)
	if err != nil {
		return false, err
	}

	// If explicitly set to platform only, the tenant must be allowed and the
	// targets must pass the shared check.
	if sc.SensorPreference == scan.SensorPreferencePlatform {
		if refusal != nil {
			return false, refusal
		}
		if s.sensorSelector != nil {
			canUse, reason := s.sensorSelector.CanUsePlatformSensors(ctx, sc.TenantID)
			if !canUse {
				return false, shared.NewDomainError(codePlatformRefused,
					fmt.Sprintf("sensor_preference is 'platform', but platform sensors are not available to this tenant: %s", reason),
					shared.ErrValidation)
			}
		}
		if err := s.sharedLimitRefusal(ctx, sc.TenantID); err != nil {
			return false, err
		}
		return true, nil
	}

	// Auto: tenant sensors first. Shared sensors only if the tenant may use them
	// and the targets pass the shared check; otherwise the job waits.
	if s.sensorSelector == nil || refusal != nil {
		return false, nil
	}
	result, err := s.sensorSelector.SelectSensor(ctx, SelectSensorRequest{
		TenantID:     sc.TenantID,
		Capabilities: []string{sc.ScannerName},
		Tool:         sc.ScannerName,
		Mode:         SelectTenantFirst,
		AllowQueue:   true,
	})
	if err != nil {
		return false, err
	}
	if (result.Sensor != nil && !result.IsPlatform) || result.TenantBusy {
		return false, nil
	}
	// Over today's limit the job waits for the organization's own sensors.
	return s.mayUseShared(ctx, sc.TenantID), nil
}

// calculateInitialPriority calculates the initial queue priority for a platform job.
func (s *Service) calculateInitialPriority(priority command.CommandPriority) int {
	switch priority {
	case command.CommandPriorityCritical:
		return 1000
	case command.CommandPriorityHigh:
		return 750
	case command.CommandPriorityNormal:
		return 500
	case command.CommandPriorityLow:
		return 250
	default:
		return 500
	}
}

// validateToolsAtTriggerTime checks that a single scan's scanner is still
// available and active (it may have been disabled or removed since the scan
// was saved). A workflow's step tools are checked by workflowStepSkips,
// which skips a step instead of refusing the run.
func (s *Service) validateToolsAtTriggerTime(ctx context.Context, sc *scan.Scan) error {
	if sc.ScanType != scan.ScanTypeSingle {
		return nil
	}
	return s.validateSingleScanTool(ctx, sc.TenantID, sc.ScannerName)
}

// validateSingleScanTool checks that the scanner tool is available and active.
func (s *Service) validateSingleScanTool(ctx context.Context, tenantID shared.ID, scannerName string) error {
	if scannerName == "" {
		return nil
	}

	tool, err := s.toolRepo.GetByName(ctx, tenantID, scannerName)
	if err != nil {
		return shared.NewDomainError(
			"TOOL_NOT_FOUND",
			fmt.Sprintf("Scanner '%s' is no longer available. Please update scan configuration.", scannerName),
			shared.ErrValidation,
		)
	}
	if !tool.IsActive {
		return shared.NewDomainError(
			"TOOL_DISABLED",
			fmt.Sprintf("Scanner '%s' is currently disabled. Please enable it or use a different scanner.", scannerName),
			shared.ErrValidation,
		)
	}
	if tool.IsCollector() {
		return shared.NewDomainError(
			"TOOL_NOT_SCANNER",
			fmt.Sprintf("'%s' is an asset collector, not a scanner: it runs on its collector sensor's own schedule. Use a scanner.", scannerName),
			shared.ErrValidation,
		)
	}
	if tool.IsConnector() && s.connectorScans == nil {
		return ErrConnectorScansUnavailable
	}

	return s.checkTenantToolEnabled(ctx, tenantID, tool)
}

// validateStepTool validates a single workflow step's tool configuration.
func (s *Service) validateStepTool(ctx context.Context, tenantID shared.ID, step *scanworkflow.Step) error {
	switch {
	case step.Tool != "":
		tool, err := s.toolRepo.GetByName(ctx, tenantID, step.Tool)
		if err != nil {
			return shared.NewDomainError(
				"TOOL_NOT_FOUND",
				fmt.Sprintf("Tool '%s' used by step '%s' is no longer available. Update the scan workflow.", step.Tool, step.StepKey),
				shared.ErrValidation,
			)
		}
		if !tool.IsActive {
			return shared.NewDomainError(
				"TOOL_DISABLED",
				fmt.Sprintf("Tool '%s' used by step '%s' is currently disabled. Please enable it or use a different tool.", step.Tool, step.StepKey),
				shared.ErrValidation,
			)
		}
		if tool.IsCollector() {
			return shared.NewDomainError(
				"TOOL_NOT_SCANNER",
				fmt.Sprintf("'%s' used by step '%s' is an asset collector, not a scanner: it runs on its collector sensor's own schedule. Use a scanner.", step.Tool, step.StepKey),
				shared.ErrValidation,
			)
		}
		if tool.IsConnector() {
			return shared.NewDomainError(
				"TOOL_NOT_SCANNER",
				fmt.Sprintf("'%s' used by step '%s' is a connector, not a scanner: it runs on its integration's connector commands. Use a scanner.", step.Tool, step.StepKey),
				shared.ErrValidation,
			)
		}
		if err := s.checkTenantToolEnabled(ctx, tenantID, tool); err != nil {
			return err
		}
	case len(step.Capabilities) > 0:
		// The planner's own rule (step_plan.go), so a step that validates
		// is a step the dispatcher can name a scanner for (F1).
		resolved, err := ResolveStepTool(ctx, s.toolRepo, tenantID, step)
		if err != nil {
			return err
		}
		// The tenant may have turned the resolved platform tool off.
		if matchingTool, gerr := s.toolRepo.GetPlatformToolByName(ctx, resolved.Name); gerr == nil && matchingTool != nil {
			if err := s.checkTenantToolEnabled(ctx, tenantID, matchingTool); err != nil {
				return err
			}
		}
	default:
		return shared.NewDomainError(
			"STEP_INVALID",
			fmt.Sprintf("Step '%s' has no tool or capabilities configured. Edit the scan workflow and configure a scanner for this step.", step.StepKey),
			shared.ErrValidation,
		)
	}

	return nil
}

// recordResolvedTargets stores what the run will scan in its context (counts
// and warnings, not the list itself), and refuses a run that would scan
// nothing: every target excluded by scope, or no target at all (an empty
// asset group and no direct targets). A command with no targets is never
// dispatched.
func recordResolvedTargets(sc *scan.Scan, r *resolvedTargets, runContext map[string]any) error {
	runContext["resolved_target_count"] = len(r.Targets)
	if r.Excluded > 0 {
		runContext["excluded_target_count"] = r.Excluded
	}
	if len(r.ExcludedDetail) > 0 {
		runContext[RunContextKeyExcludedTargets] = r.ExcludedDetail
	}
	if r.Archived > 0 {
		runContext["archived_target_count"] = r.Archived
	}
	if len(r.Warnings) > 0 {
		prev, _ := runContext["dispatch_warnings"].([]string)
		runContext["dispatch_warnings"] = append(prev, r.Warnings...)
	}
	if r.Unconfirmed > 0 {
		runContext["unconfirmed_target_count"] = r.Unconfirmed
	}
	if r.WildcardOnly > 0 {
		runContext["wildcard_only_target_count"] = r.WildcardOnly
	}
	if r.ProviderHeld > 0 {
		runContext["provider_address_target_count"] = r.ProviderHeld
	}
	if r.Incompatible > 0 {
		runContext["incompatible_target_count"] = r.Incompatible
	}
	if r.NotOne > 0 {
		runContext["not_one_target_count"] = r.NotOne
	}
	if r.TierExceeded > 0 {
		runContext["tier_exceeded_target_count"] = r.TierExceeded
	}
	if r.InternalOutsideZones > 0 {
		runContext["internal_outside_zones_target_count"] = r.InternalOutsideZones
	}
	if len(r.TargetTypes) > 0 {
		runContext[RunContextKeyTargetTypes] = r.TargetTypes
	}
	if len(r.Expansion) > 0 {
		runContext[RunContextKeyTargetExpansion] = r.Expansion
	}
	if r.Selection != nil {
		runContext[RunContextKeySelection] = *r.Selection
	}
	if len(r.SelectorRoots) > 0 {
		runContext[RunContextKeySelectorRoots] = r.SelectorRoots
	}
	if len(r.Targets) == 0 && r.NotOne > 0 && r.Incompatible+r.Unconfirmed+r.WildcardOnly+r.ProviderHeld == 0 && r.Excluded == 0 {
		return shared.NewDomainError(codeNotOneTarget,
			fmt.Sprintf("Nothing to scan: %s. Correct the names of these assets or the scan's targets, then run it again.", onetarget.ErrNotOne),
			shared.ErrValidation)
	}
	if len(r.Targets) == 0 && r.Incompatible > 0 && r.Unconfirmed+r.WildcardOnly+r.ProviderHeld == 0 && r.Excluded == 0 {
		return shared.NewDomainError(codeNoCompatibleTargets,
			fmt.Sprintf("This scan has no target its scanner can scan: %s. Pick a scanner for these asset types or change the asset group.", r.IncompatibleReason),
			shared.ErrValidation)
	}
	if len(r.Targets) == 0 && r.TierExceeded > 0 && r.Unconfirmed+r.WildcardOnly+r.ProviderHeld == 0 && r.Excluded == 0 {
		return shared.NewDomainError(codeTierExceeds,
			"No target of this scan may be probed at this scanner's tier: the scope entries covering them allow less. Raise the entry's tier in Scoping > Scope, or use a less intrusive scanner.",
			shared.ErrValidation)
	}
	if len(r.Targets) == 0 && r.Unconfirmed+r.WildcardOnly+r.ProviderHeld > 0 && r.Excluded == 0 {
		return shared.NewDomainError("ALL_TARGETS_UNCONFIRMED",
			"No target of this scan is authorized for active scanning; nothing to scan. Confirm their ownership on each asset's Ownership tab, or cover them with a scope target in Scoping > Scope.",
			shared.ErrValidation)
	}
	if len(r.Targets) == 0 && r.InternalOutsideZones > 0 && r.Unconfirmed+r.WildcardOnly+r.ProviderHeld == 0 && r.Excluded == 0 {
		return shared.NewDomainError("INTERNAL_TARGET_OUTSIDE_ZONES",
			"This scan has only internal address targets outside every scan zone; nothing to scan. Add the ranges to a scan zone in Settings > Scan zones.",
			shared.ErrValidation).WithDetails(map[string]any{splitGroupRefused: zoneNoneRefusals(r.SkippedNames[SkipInternalNoZone])})
	}
	if len(r.Targets) == 0 && r.Excluded > 0 {
		msg := "Every target of this scan is excluded by scope; nothing to scan."
		if len(r.ExcludedHints) > 0 {
			msg += " " + strings.Join(r.ExcludedHints, "; ") + "."
		}
		return shared.NewDomainError("ALL_TARGETS_EXCLUDED", msg, shared.ErrValidation)
	}
	if len(r.Targets) == 0 {
		msg := "This scan has no targets: it has no direct targets and its asset group(s) have no assets. Add assets to the group or targets to the scan."
		if len(sc.Targets) == 0 && !sc.HasAssetGroup() && sc.AssetSelection == nil {
			// Only a scan that lost its rule gets here: every save asks for a
			// target. The rule itself is kept in the description.
			msg = "This scan has no targets. If they were chosen by tag or filter, the rule was removed when an older version was installed; the scan's description keeps it. Edit the scan and choose its targets again."
		}
		if len(r.Warnings) > 0 {
			msg += " (" + strings.Join(r.Warnings, "; ") + ")"
		}
		return shared.NewDomainError("NO_TARGETS", msg, shared.ErrValidation)
	}
	return nil
}

// groupScanMember is a group member to dispatch: the asset id, the name the
// scanner is handed, and every value scope exclusions are tested against.
type groupScanMember struct {
	ID          shared.ID
	Name        string
	MatchValues []string
	// Type is the stored (type, sub_type) the scanner type gate reads.
	Type asset.TypeRef
	// Selector is the typed selector that expanded to this member, for
	// selector members.
	Selector string
}

// groupScanMemberPage is the keyset page size for group members; the
// repository caps it at 1000.
const groupScanMemberPage = 1000

// listGroupScanMembers reads an asset group's scannable members, one asset
// each, in keyset pages: only assets of the scan's tenant, archived assets
// left out and counted. Offset paging over a list ordered by name could skip
// or repeat members when two shared a sort key or the group changed mid-read.
func (s *Service) listGroupScanMembers(ctx context.Context, tenantID, groupID shared.ID) ([]groupScanMember, int, error) {
	var (
		out      []groupScanMember
		archived int
		q        = assetgroup.ScanMemberQuery{TenantID: tenantID, GroupID: groupID, Limit: groupScanMemberPage}
	)
	for {
		page, err := s.assetGroupRepo.ListScanMembers(ctx, q)
		if err != nil {
			return nil, 0, err
		}
		archived += int(page.ArchivedCount)
		for _, m := range page.Members {
			out = append(out, groupScanMember{
				ID:          m.ID,
				Name:        m.Name,
				MatchValues: scope.AssetExclusionValues(m.Type, m.Name, m.Properties),
				Type:        asset.TypeRef{Type: asset.AssetType(m.Type), SubType: m.SubType},
			})
		}
		// Stop before materializing a huge group: exclusions only remove
		// targets, so this many members can never fit in one run.
		if len(out) > 2*maxResolvedTargets {
			return nil, 0, fmt.Errorf("%w: asset group %s has more than %d scannable assets, more than the %d targets allowed per run",
				shared.ErrValidation, groupID, 2*maxResolvedTargets, maxResolvedTargets)
		}
		// An empty page ends the read; a short one does not, so a repository
		// that clamps the page size cannot cut the group short.
		if len(page.Members) == 0 {
			return out, archived, nil
		}
		last := page.Members[len(page.Members)-1]
		q.AfterName, q.AfterID = last.Name, last.ID
	}
}

// filterAssetsForSingleScan applies smart filtering based on scanner-asset compatibility.
// Returns FilteringResult showing which assets will be scanned vs skipped.
func (s *Service) filterAssetsForSingleScan(ctx context.Context, sc *scan.Scan) (*FilteringResult, error) {
	// Skip if no target mapping repo configured
	if s.targetMappingRepo == nil {
		return nil, nil
	}

	// Get scanner tool to check supported targets
	scannerTool, err := s.toolRepo.GetByName(ctx, sc.TenantID, sc.ScannerName)
	if err != nil {
		return nil, fmt.Errorf("get scanner tool: %w", err)
	}

	// If tool has no supported targets defined, scan all assets (no filtering)
	if len(scannerTool.SupportedTargets) == 0 {
		return nil, nil
	}

	// Get asset type counts across every asset group of the scan
	assetTypeCounts := map[asset.TypeRef]int64{}
	listed := map[shared.ID]bool{}
	for _, groupID := range sc.GetAllAssetGroupIDs() {
		if listed[groupID] {
			continue
		}
		listed[groupID] = true
		counts, err := s.assetGroupRepo.CountAssetsByType(ctx, groupID)
		if err != nil {
			return nil, fmt.Errorf("count assets by type: %w", err)
		}
		for t, n := range counts {
			assetTypeCounts[t] += n
		}
	}

	if len(assetTypeCounts) == 0 {
		return nil, nil
	}

	// Create filter service and apply filtering
	filterService := NewAssetFilterService(s.targetMappingRepo, s.assetGroupRepo)
	result, err := filterService.FilterAssetsForScan(ctx, scannerTool.SupportedTargets, scannerTool.Name, assetTypeCounts)
	if err != nil {
		return nil, fmt.Errorf("filter assets: %w", err)
	}

	return result, nil
}

// oneLine strips line breaks from a user-supplied value before it is logged
// (a step key is free text from the workflow author).
func oneLine(v string) string {
	return strings.ReplaceAll(strings.ReplaceAll(v, "\n", " "), "\r", " ")
}
