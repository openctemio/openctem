package scan

import (
	"context"
	"encoding/json"
	"fmt"

	tooldom "github.com/openctemio/openctem/server/internal/app/tool"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"

	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
)

// Workflow preview (lite): what a workflow scan would do before it is saved
// or triggered, per step and for its targets, computed by the code the
// trigger runs. Read-only: no scan, run or command is created.
//
//   - per step: the capability and tier, the tool the planner picks
//     (ResolveStepTool) and whether an online sensor that may run it exists
//     (the trigger's NO_SENSOR_FOR_TOOL check, same message);
//   - the targets: the zone routing preview with the scan type workflow
//     (the trigger's target resolution, scope exclusions, zone plan);
//   - the scan windows of the targets at the workflow's highest tier
//     (Targets.Windows): which wait and until when, which never open.
//
// A blocking verdict is one the trigger would refuse with.

// maxWorkflowPreviewSamples bounds the per-target sample of a preview.
const maxWorkflowPreviewSamples = 20

// WorkflowPreviewInput is a workflow and the targets a scan would run it on.
type WorkflowPreviewInput struct {
	TenantID       string
	UserID         string // the caller: the preview runs in their act scope
	ScanWorkflowID string
	Targets        []string
	AssetGroupIDs  []string
	AssetSelection json.RawMessage // a rule that chooses assets, as on a scan
	ScanZoneID     string
	// Depth is the scan's depth ("" = standard): the preview shows which
	// steps it skips and the params each step runs with.
	Depth string
}

// WorkflowPreviewNode is what one step would run.
type WorkflowPreviewNode struct {
	StepKey    string `json:"step_key"`
	Name       string `json:"name"`
	Capability string `json:"capability,omitempty"`
	Tier       string `json:"tier,omitempty"`
	// Tool is the tool the planner picks now; Pinned when the step names it.
	Tool       string   `json:"tool,omitempty"`
	Pinned     bool     `json:"pinned"`
	Candidates []string `json:"candidates"`
	// Availability is the tool's sensor status (ready, offline_only,
	// no_sensor, ...) with the counts behind it; nil when unknown.
	Availability *WorkflowPreviewAvailability `json:"availability,omitempty"`
	// ChunkSize is how many targets one command of the step takes when
	// the step is cut into chunks (0: the step is one command).
	ChunkSize int `json:"chunk_size,omitempty"`
	// MaxParallelSensors is how many sensors can work on the step at once:
	// every online sensor that may run the tool for a chunked step, one
	// otherwise; 0 when none can (or availability is unknown).
	MaxParallelSensors int `json:"max_parallel_sensors"`
	// Blocking is what the trigger would refuse this step with.
	Blocking *PreviewError `json:"blocking,omitempty"`
	// Skipped says why the run would skip the step: the depth
	// (DEPTH_SKIPPED) or no installed tool for an optional step
	// (TOOL_NOT_INSTALLED). A skipped step never blocks.
	Skipped *PreviewError `json:"skipped,omitempty"`
	// DepthParams are the standard params the depth sets on the step, and
	// MaxTargets its target cap at the depth (0: the stage's own).
	DepthParams map[string]any `json:"depth_params,omitempty"`
	MaxTargets  int            `json:"max_targets,omitempty"`
}

// WorkflowPreviewAvailability is a tool's sensor availability.
type WorkflowPreviewAvailability struct {
	Status          string `json:"status"`
	SensorsOnline   int    `json:"sensors_online"`
	SensorsTotal    int    `json:"sensors_total"`
	SensorsExcluded int    `json:"sensors_excluded"`
}

// WorkflowPreview is the preview of a workflow scan.
type WorkflowPreview struct {
	Nodes   []WorkflowPreviewNode `json:"nodes"`
	Targets *ZoneRoutingPreview   `json:"targets"`
	// Blocking: a trigger with these settings would be refused.
	Blocking bool `json:"blocking"`
}

// PreviewWorkflow previews a workflow scan. The workflow must be the
// tenant's or a system workflow; anything else is not found.
func (s *Service) PreviewWorkflow(ctx context.Context, in WorkflowPreviewInput) (*WorkflowPreview, error) {
	tenantID, err := shared.IDFromString(in.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	pid, err := shared.IDFromString(in.ScanWorkflowID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid scan workflow id", shared.ErrValidation)
	}
	tpl, err := s.templateRepo.GetWithSteps(ctx, pid)
	if err != nil {
		return nil, err
	}
	if !tpl.IsSystemTemplate && tpl.TenantID != tenantID {
		return nil, shared.ErrNotFound
	}

	selection, _, err := ParseAssetSelection(in.AssetSelection)
	if err != nil {
		return nil, err
	}
	targets, err := s.PreviewZoneRouting(ctx, ZoneRoutingPreviewInput{
		TenantID:       in.TenantID,
		UserID:         in.UserID,
		Targets:        in.Targets,
		AssetGroupIDs:  in.AssetGroupIDs,
		AssetSelection: selection,
		ScanType:       "workflow",
		ScanZoneID:     in.ScanZoneID,
		Tier:           new(workflowTier(tpl.Steps)),
	})
	if err != nil {
		return nil, err
	}
	if len(targets.Targets) > maxWorkflowPreviewSamples {
		targets.Targets = targets.Targets[:maxWorkflowPreviewSamples]
	}

	var zoneID *shared.ID
	if targets.SelectedZoneID != "" {
		z, _ := shared.IDFromString(targets.SelectedZoneID)
		zoneID = &z
	}

	out := &WorkflowPreview{Nodes: make([]WorkflowPreviewNode, 0, len(tpl.Steps)), Targets: targets}
	depth, err := scanworkflow.ParseDepth(in.Depth)
	if err != nil {
		return nil, err
	}
	ctx = tooldom.WithAvailabilityMemo(ctx) // one tenant view for every step
	for _, step := range tpl.Steps {
		node := s.previewStepAtDepth(ctx, tenantID, zoneID, step, depth)
		if node.Blocking != nil {
			out.Blocking = true
		}
		out.Nodes = append(out.Nodes, node)
	}
	markDependentsSkipped(tpl, out.Nodes)
	if targets.Error != nil {
		out.Blocking = true
	}
	return out, nil
}

// maxParallelSensors is how many sensors can work on a step at once: a
// chunked step is shared by every online eligible sensor, an unchunked one
// runs on one.
func maxParallelSensors(chunkSize, online int) int {
	if online <= 0 {
		return 0
	}
	if chunkSize > 0 {
		return online
	}
	return 1
}

// Codes of a step the run would skip.
const (
	CodeDepthSkipped     = "DEPTH_SKIPPED"
	CodeToolNotInstalled = "TOOL_NOT_INSTALLED"
)

// previewStepAtDepth is previewStep at the scan's depth: a step the depth
// skips is reported skipped (its tool is never needed), an optional step
// without a tool is skipped instead of blocking, and the others resolve
// with the depth's params.
func (s *Service) previewStepAtDepth(ctx context.Context, tenantID shared.ID, zoneID *shared.ID, step *scanworkflow.Step, depth scanworkflow.Depth) WorkflowPreviewNode {
	overlay := step.RunPolicy.Overlay(depth)
	if reason := step.RunPolicy.DepthSkipReason(depth, StepIntensityTier(step)); reason != "" {
		node := WorkflowPreviewNode{StepKey: step.StepKey, Name: step.Name, Candidates: []string{},
			Skipped: &PreviewError{Code: CodeDepthSkipped, Message: reason}}
		if st, ok := stage.ForStep(step.Tool, step.Capabilities); ok {
			node.Capability, node.Tier = st.ID(), st.Tier.String()
		}
		return node
	}
	node := s.previewStep(ctx, tenantID, zoneID, StepAtDepth(step, depth))
	node.DepthParams, node.MaxTargets = previewDepthParams(step, depth, overlay.Params), overlay.MaxTargets
	if node.Blocking != nil && step.RunPolicy.Optional && node.Blocking.Code == codeNoMatchingTool {
		node.Skipped = &PreviewError{Code: CodeToolNotInstalled,
			Message: "Skipped: available when a tool that runs this capability is installed."}
		node.Blocking = nil
	}
	return node
}

// markDependentsSkipped marks the steps that need the results of a step the
// run skips for want of a tool as DEPENDENCY_SKIPPED, as the trigger does
// (SkipDependents). Steps the depth skips are not counted, and a node that
// already blocks or is skipped keeps its own verdict.
func markDependentsSkipped(tpl *scanworkflow.Workflow, nodes []WorkflowPreviewNode) {
	skips := map[string]StepSkip{}
	for _, n := range nodes {
		if n.Skipped != nil && n.Skipped.Code != CodeDepthSkipped {
			skips[n.StepKey] = StepSkip{Code: n.Skipped.Code}
		}
	}
	if len(skips) == 0 {
		return
	}
	SkipDependents(tpl.Steps, skips, tpl.Settings.ContinueOnFailedDependency, nil)
	for i := range nodes {
		n := &nodes[i]
		if sk, ok := skips[n.StepKey]; ok && sk.Dependency && n.Skipped == nil && n.Blocking == nil {
			n.Skipped = &PreviewError{Code: scanrun.FailureDependencySkipped, Message: sk.Reason}
		}
	}
}

// previewStep resolves one step as the trigger would.
func (s *Service) previewStep(ctx context.Context, tenantID shared.ID, zoneID *shared.ID, step *scanworkflow.Step) WorkflowPreviewNode {
	node := WorkflowPreviewNode{StepKey: step.StepKey, Name: step.Name, Candidates: []string{}}
	resolved, err := ResolveStepTool(ctx, s.toolRepo, tenantID, step)
	if err != nil {
		node.Blocking = previewError(err)
		if st, ok := stage.ForStep(step.Tool, step.Capabilities); ok {
			node.Capability, node.Tier = st.ID(), st.Tier.String()
		}
		return node
	}
	node.Tool, node.Pinned = resolved.Name, resolved.Pinned
	node.Candidates = append(node.Candidates, resolved.Candidates...)
	if resolved.HasStage {
		node.Capability, node.Tier = resolved.Capability(), resolved.Stage.Tier.String()
		node.ChunkSize = resolved.Stage.ChunkSizeFor(resolved.Name)
	}
	if s.toolAvailability == nil {
		return node
	}
	ta, err := s.toolAvailability.ToolAvailabilityFor(ctx, tenantID, zoneID, resolved.Name)
	if err != nil || ta == nil {
		return node // unknown: the trigger lets it through too
	}
	node.Availability = &WorkflowPreviewAvailability{
		Status: string(ta.Status), SensorsOnline: ta.SensorsOnline,
		SensorsTotal: ta.SensorsTotal, SensorsExcluded: ta.SensorsExcluded,
	}
	node.MaxParallelSensors = maxParallelSensors(node.ChunkSize, ta.SensorsOnline)
	if !ta.Runnable() && ta.Status != sensordom.ToolDisabled {
		node.Blocking = &PreviewError{Code: CodeNoSensorForTool, Message: toolUnavailableMessage(ta, step.StepKey, zoneID != nil)}
	} else if ta.Status != sensordom.ToolDisabled {
		if gap := stepCapabilityGap(ta, step, resolved.Name, zoneID); gap != nil {
			node.Blocking = &PreviewError{Code: CodeNoSensorForTool, Message: gap.Domain.Message}
		}
	}
	return node
}

// previewDepthParams are the params the step takes from its depth: the
// overlay's, and the capability's depth defaults for the params neither the
// step nor the overlay sets (stage.DepthDefaults).
func previewDepthParams(step *scanworkflow.Step, depth scanworkflow.Depth, overlay map[string]any) map[string]any {
	st, ok := stage.ForStep(step.Tool, step.Capabilities)
	if !ok {
		return overlay
	}
	defs := st.DepthDefaults(string(depth))
	if len(defs) == 0 {
		return overlay
	}
	out := make(map[string]any, len(overlay)+len(defs))
	for k, v := range defs {
		if cur, set := step.Config[k]; !set || cur == nil {
			out[k] = v
		}
	}
	for k, v := range overlay {
		out[k] = v
	}
	return out
}
