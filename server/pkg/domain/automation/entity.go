// Package automation defines the automation (event rule) domain entities.
// Unlike Scan workflows (scan execution), Workflows handle general automation:
// notifications, ticket creation, assignments, escalations, and triggering scan workflows.
package automation

import (
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// RunStatusSuccess / RunStatusError are the two extra status strings
// the scheduler reports. The canonical RunStatus type lives in run.go;
// these sit next to it as plain strings because RecordRun accepts the
// untyped string from the database row.
const (
	RunStatusSuccess = "success"
	RunStatusError   = "error"
)

// Workflow represents an automation workflow definition.
type Workflow struct {
	ID          shared.ID
	TenantID    shared.ID
	Name        string
	Description string

	// Status
	IsActive bool
	// DisabledReason says why the platform switched the automation off
	// (DisabledReasonRemovedType); "" when it did not. Switching it on
	// clears it.
	DisabledReason string
	// OwnerRefusedAt is when a step was first refused because of the owner
	// (OwnerRefusalMarker); nil when none is.
	OwnerRefusedAt *time.Time

	// Mode: live runs execute the published version; simulate runs execute
	// the draft and only record what they would do (version.go).
	Mode Mode
	// PublishedVersionID is the version live runs execute (nil before the
	// first publish).
	PublishedVersionID *shared.ID
	// MaxChangesPerRun caps the changes of one live run (0: the default;
	// guardrails.go).
	MaxChangesPerRun int

	// Metadata
	Tags []string

	// Nodes and edges (loaded separately)
	Nodes []*Node
	Edges []*Edge

	// Summary is what a list shows of the draft graph: the kinds of its
	// trigger and steps, never their configuration. Set by List only.
	Summary *WorkflowSummary

	// Execution statistics
	TotalRuns      int
	SuccessfulRuns int
	FailedRuns     int
	LastRunID      *shared.ID
	LastRunAt      *time.Time
	LastRunStatus  string

	// Audit
	CreatedBy *shared.ID
	CreatedAt time.Time
	UpdatedAt time.Time
}

// WorkflowSummary is the draft graph of an automation reduced to kinds: the
// trigger's type and each step's type, in builder order (creation order of
// the nodes). Configuration values (addresses, names, expressions) are not
// part of it.
type WorkflowSummary struct {
	TriggerType string
	Steps       []StepKind
	// DraftChanged: the automation runs its published version and the draft
	// differs from it; the kinds are those of the published version.
	DraftChanged bool
}

// StepKind is one step of a summary: its node type (action, condition,
// notification) and its kind (the action or notification type; empty for a
// condition, whose expression can hold values).
type StepKind struct {
	NodeType string
	Kind     string
}

// NewWorkflow creates a new workflow.
func NewWorkflow(tenantID shared.ID, name, description string) (*Workflow, error) {
	if name == "" {
		return nil, shared.NewDomainError("VALIDATION", "name is required", shared.ErrValidation)
	}

	now := time.Now()
	return &Workflow{
		ID:          shared.NewID(),
		TenantID:    tenantID,
		Name:        name,
		Description: description,
		IsActive:    true,
		Mode:        ModeSimulate,
		Tags:        []string{},
		Nodes:       []*Node{},
		Edges:       []*Edge{},
		CreatedAt:   now,
		UpdatedAt:   now,
	}, nil
}

// SetCreatedBy sets the user who created the workflow.
func (w *Workflow) SetCreatedBy(userID shared.ID) {
	w.CreatedBy = &userID
}

// Activate activates the workflow.
func (w *Workflow) Activate() {
	w.IsActive = true
	w.DisabledReason = ""
	w.UpdatedAt = time.Now()
}

// Deactivate deactivates the workflow.
func (w *Workflow) Deactivate() {
	w.IsActive = false
	w.UpdatedAt = time.Now()
}

// AddNode adds a node to the workflow.
func (w *Workflow) AddNode(node *Node) {
	node.WorkflowID = w.ID
	w.Nodes = append(w.Nodes, node)
	w.UpdatedAt = time.Now()
}

// AddEdge adds an edge to the workflow.
func (w *Workflow) AddEdge(edge *Edge) {
	edge.WorkflowID = w.ID
	w.Edges = append(w.Edges, edge)
	w.UpdatedAt = time.Now()
}

// GetNodeByKey returns a node by its key.
func (w *Workflow) GetNodeByKey(key string) *Node {
	for _, n := range w.Nodes {
		if n.NodeKey == key {
			return n
		}
	}
	return nil
}

// GetTriggerNodes returns all trigger nodes.
func (w *Workflow) GetTriggerNodes() []*Node {
	var triggers []*Node
	for _, n := range w.Nodes {
		if n.NodeType == NodeTypeTrigger {
			triggers = append(triggers, n)
		}
	}
	return triggers
}

// GetDownstreamNodes returns nodes that depend on the given node.
func (w *Workflow) GetDownstreamNodes(nodeKey string) []*Node {
	var downstream []*Node
	for _, edge := range w.Edges {
		if edge.SourceNodeKey == nodeKey {
			if node := w.GetNodeByKey(edge.TargetNodeKey); node != nil {
				downstream = append(downstream, node)
			}
		}
	}
	return downstream
}

// ValidateGraph validates the workflow graph structure.
func (w *Workflow) ValidateGraph() error {
	nodeKeys := make(map[string]bool)

	// Check for unique node keys
	for _, node := range w.Nodes {
		if nodeKeys[node.NodeKey] {
			return shared.NewDomainError("VALIDATION", "duplicate node key: "+node.NodeKey, shared.ErrValidation)
		}
		nodeKeys[node.NodeKey] = true
	}

	// Validate edges reference existing nodes
	for _, edge := range w.Edges {
		if !nodeKeys[edge.SourceNodeKey] {
			return shared.NewDomainError("VALIDATION", "edge references unknown source node: "+edge.SourceNodeKey, shared.ErrValidation)
		}
		if !nodeKeys[edge.TargetNodeKey] {
			return shared.NewDomainError("VALIDATION", "edge references unknown target node: "+edge.TargetNodeKey, shared.ErrValidation)
		}
	}

	// Check for at least one trigger
	triggers := w.GetTriggerNodes()
	if len(triggers) == 0 {
		return shared.NewDomainError("VALIDATION", "workflow must have at least one trigger node", shared.ErrValidation)
	}

	// No edge into a trigger, condition edges carry yes/no, no cycle, and
	// every node is reached from a trigger.
	return w.validateTopology(true)
}

// RecordRun records the result of a workflow run.
func (w *Workflow) RecordRun(runID shared.ID, status string) {
	w.LastRunID = &runID
	now := time.Now()
	w.LastRunAt = &now
	w.LastRunStatus = status
	w.normalizeRunCounters()
	w.TotalRuns++

	if status == string(RunStatusCompleted) || status == RunStatusSuccess {
		w.SuccessfulRuns++
	} else if status == string(RunStatusFailed) || status == RunStatusError {
		w.FailedRuns++
	}

	w.UpdatedAt = now
}

// SuccessRate returns the share of runs that succeeded, in 0..1.
func (w *Workflow) SuccessRate() float64 {
	return shared.RateOf(w.SuccessfulRuns, w.TotalRuns)
}

// normalizeRunCounters brings counters read from storage back into a
// consistent shape (none negative, successes + failures never above the
// total) before a run is counted, so the next write always keeps
// successful_runs + failed_runs <= total_runs.
func (w *Workflow) normalizeRunCounters() {
	w.TotalRuns = max(w.TotalRuns, 0)
	w.SuccessfulRuns = min(max(w.SuccessfulRuns, 0), w.TotalRuns)
	w.FailedRuns = min(max(w.FailedRuns, 0), w.TotalRuns-w.SuccessfulRuns)
}

// Clone creates a copy of the workflow with a new ID.
func (w *Workflow) Clone(newName string) *Workflow {
	now := time.Now()
	clone := &Workflow{
		ID:          shared.NewID(),
		TenantID:    w.TenantID,
		Name:        newName,
		Description: w.Description,
		IsActive:    true,
		Mode:        ModeSimulate,
		Tags:        make([]string, len(w.Tags)),
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	copy(clone.Tags, w.Tags)

	// Clone nodes
	clone.Nodes = make([]*Node, len(w.Nodes))
	for i, node := range w.Nodes {
		clone.Nodes[i] = node.Clone()
		clone.Nodes[i].WorkflowID = clone.ID
	}

	// Clone edges
	clone.Edges = make([]*Edge, len(w.Edges))
	for i, edge := range w.Edges {
		clone.Edges[i] = edge.Clone()
		clone.Edges[i].WorkflowID = clone.ID
	}

	return clone
}
