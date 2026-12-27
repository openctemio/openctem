package handler

import (
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The list answer carries the kinds of the trigger and steps and their
// count, nothing from the configuration.
func TestToWorkflowResponse_SummaryHasKindsOnly(t *testing.T) {
	wf := &automation.Workflow{
		ID: shared.NewID(), TenantID: shared.NewID(), Name: "x",
		Summary: &automation.WorkflowSummary{
			TriggerType: "finding_created",
			Steps:       []automation.StepKind{{NodeType: "action", Kind: "assign_user"}, {NodeType: "condition"}},
		},
	}
	raw, err := json.Marshal(toWorkflowResponse(wf))
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Summary struct {
			TriggerType string `json:"trigger_type"`
			StepCount   int    `json:"step_count"`
			Steps       []struct {
				NodeType string `json:"node_type"`
				Kind     string `json:"kind"`
			} `json:"steps"`
		} `json:"summary"`
		Nodes []any `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.Summary.TriggerType != "finding_created" || out.Summary.StepCount != 2 ||
		len(out.Summary.Steps) != 2 || out.Summary.Steps[0].Kind != "assign_user" || out.Summary.Steps[1].NodeType != "condition" {
		t.Fatalf("summary = %+v", out.Summary)
	}
	if len(out.Nodes) != 0 {
		t.Fatalf("a list answer carries configuration: %s", raw)
	}
}

// A running automation whose draft differs from its published version is
// flagged in the list answer.
func TestToWorkflowResponse_SummaryFlagsUnpublishedChanges(t *testing.T) {
	wf := &automation.Workflow{
		ID: shared.NewID(), TenantID: shared.NewID(), Name: "x",
		Summary: &automation.WorkflowSummary{TriggerType: "manual", DraftChanged: true},
	}
	if !toWorkflowResponse(wf).DraftChanged {
		t.Fatal("draft_changed is false for a summary with unpublished changes")
	}
	wf.Summary.DraftChanged = false
	if toWorkflowResponse(wf).DraftChanged {
		t.Fatal("draft_changed is true without unpublished changes")
	}
}
