package scanrun

// Step run policies at dispatch: the run's depth decides whether a step
// runs and with which standard params, and an optional step that waits for
// a tool is skipped with the reason (so is a required one: a run goes as
// far as the organization's tools support). Design: docs/architecture/scan-stages.md
// §1.5 (depth, run policies, optional steps).

import (
	"context"
	"errors"
	"fmt"
	"strings"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
)

// codeNoMatchingTool is scan.ResolveStepTool's refusal when no active tool
// runs the step's capability.
const codeNoMatchingTool = "NO_MATCHING_TOOL"

// RunDepth is the depth a run started with (scan.RunDepth).
func RunDepth(run *scanrun.Run) scanworkflow.Depth { return scanapp.RunDepth(run) }

// depthSkipReason is why the step does not run at the run's depth ("" when
// it runs).
func depthSkipReason(run *scanrun.Run, step *scanworkflow.Step) string {
	return scanapp.DepthSkipReason(run, step)
}

// stepAtDepth is the step as it runs at the run's depth (scan.StepAtDepth):
// its config with the depth's standard params merged over it, then the
// scan's own per-step overrides (scan.StepParams) over both. The capability's
// depth defaults are the lowest layer and are filled in once the tool is
// resolved. The step itself is not changed.
func stepAtDepth(run *scanrun.Run, step *scanworkflow.Step) *scanworkflow.Step {
	return scanapp.StepWithScanParams(run, scanapp.StepAtDepth(step, RunDepth(run)))
}

// stepTargetCap is the step's target cap at the run's depth (0: the stage's
// own cap). Lower-only: the hop router never raises a stage or run cap.
func stepTargetCap(run *scanrun.Run, step *scanworkflow.Step) int {
	if step == nil {
		return 0
	}
	return step.RunPolicy.Overlay(RunDepth(run)).MaxTargets
}

// checkStepDepth refuses a resolved tool that sends traffic to its targets
// in a passive-depth run (the scheduler skips such a step first; this is
// the last check before a command exists).
func checkStepDepth(run *scanrun.Run, resolved scanapp.StepTool) error {
	if RunDepth(run) != scanworkflow.DepthPassive {
		return nil
	}
	if resolved.HasStage && !resolved.Stage.Tier.Passive() {
		return fmt.Errorf("%w: tool %s sends traffic to its targets and the run is at Passive depth; not dispatched",
			shared.ErrValidation, resolved.Name)
	}
	if resolved.HasStage && stage.ToolNetwork(resolved.Name).TouchesTargets() {
		return fmt.Errorf("%w: tool %s sends traffic to its targets and the run is at Passive depth; not dispatched",
			shared.ErrValidation, resolved.Name)
	}
	return nil
}

// noToolSkip is the skip of a step, required or optional, that cannot run
// because no tool implements its capability (the planner's
// NO_MATCHING_TOOL): the run goes on without it and ends partial. ok is
// false when err is something else, which then fails the step as before.
func noToolSkip(step *scanworkflow.Step, err error) (reason, code string, ok bool) {
	if step == nil || err == nil {
		return "", "", false
	}
	var skip *stepSkipError
	if errors.As(err, &skip) {
		return skip.skip.Reason, skip.skip.Code, true
	}
	var de *shared.DomainError
	if !errors.As(err, &de) || de.Code != codeNoMatchingTool {
		return "", "", false
	}
	return scanapp.NoToolSkipReason(step), scanrun.FailureNoMatchingTool, true
}

// stepSkipError stops the queueing of a step that is skipped with a code.
type stepSkipError struct{ skip scanapp.StepSkip }

func (e *stepSkipError) Error() string { return e.skip.Reason }

// checkStepSensors refuses to queue a step for the organization's own
// sensors when none of them could ever take its job (*stepSkipError): the
// job would hold the run until its deadline.
func (s *Service) checkStepSensors(ctx context.Context, run *scanrun.Run, step *scanworkflow.Step, tool string) error {
	if s.stepGate == nil {
		return nil
	}
	if skip, ok := s.stepGate.StepSensorSkip(ctx, run.TenantID, scanrun.ScanZoneFromContext(run.Context), tool, step); ok {
		return &stepSkipError{skip: skip}
	}
	return nil
}

// hasDepthParams reports whether the policy sets standard params at any
// depth.
func hasDepthParams(p scanworkflow.RunPolicy) bool {
	for _, o := range p.Depths {
		if len(o.Params) > 0 {
			return true
		}
	}
	return false
}

// checkRunPolicyParams checks the step's depth params against its
// capability contract: standard params only (no tool extras, which an auto
// step could hand to any implementation), each with the contract's type and
// bounds, and the step's config at each depth valid as a whole.
func checkRunPolicyParams(step *scanworkflow.Step, st stage.Stage) error {
	for _, d := range scanworkflow.Depths() {
		o, ok := step.RunPolicy.Depths[d]
		if !ok || len(o.Params) == 0 {
			continue
		}
		if key, ok := stage.InvalidStandardParam(st, o.Params); !ok {
			return fmt.Errorf("%w: step '%s': run_policy.depths.%s.params: %q is not a valid standard param of %s",
				shared.ErrValidation, step.StepKey, d, key, st.Name)
		}
		if stage.ValidateParams(st, step.RunPolicy.ConfigAt(step.Config, d), step.Tool) != nil {
			return fmt.Errorf("%w: step '%s': its settings at %s depth are not valid for %s",
				shared.ErrValidation, step.StepKey, d, st.Name)
		}
	}
	return nil
}

// validatedCapabilities are the capabilities the security validator checks
// for a step: an optional step's planned capability (it waits for a tool)
// is left to the workflow graph check, which accepts it only there; every
// other capability is checked as before.
func validatedCapabilities(caps []string, policy *scanworkflow.RunPolicy) []string {
	if policy == nil || !policy.Optional {
		return caps
	}
	out := make([]string, 0, len(caps))
	for _, c := range caps {
		if stage.IsPlanned(stage.Key(strings.ToLower(strings.TrimSpace(c)))) {
			continue
		}
		out = append(out, c)
	}
	return out
}
