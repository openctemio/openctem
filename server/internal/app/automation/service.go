// Package automation implements the application service for automations (event rules When/If/Then) — orchestrates pkg/domain/automation entities and cross-cutting concerns (audit, notifications, RBAC).
package automation

import (
	"context"
	"errors"
	"fmt"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"

	"github.com/openctemio/openctem/server/pkg/domain/audit"
	automationdom "github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Run limits: how many runs may wait or run at once (the executor runs a
// bounded number per tenant and queues the rest). The hourly quotas are in
// automationdom (run_limits.go).
const (
	// MaxConcurrentWorkflowRunsPerWorkflow caps the waiting and running runs
	// of one workflow.
	MaxConcurrentWorkflowRunsPerWorkflow = automationdom.MaxActiveRunsPerWorkflow

	// MaxConcurrentWorkflowRunsPerTenant caps the waiting and running runs
	// of one tenant.
	MaxConcurrentWorkflowRunsPerTenant = automationdom.MaxActiveRunsPerTenant
)

// WorkflowService handles workflow-related business operations.
type WorkflowService struct {
	workflowRepo automationdom.WorkflowRepository
	nodeRepo     automationdom.NodeRepository
	edgeRepo     automationdom.EdgeRepository
	runRepo      automationdom.RunRepository
	nodeRunRepo  automationdom.NodeRunRepository
	versions     automationdom.VersionRepository
	deliveries   automationdom.DeliveryRepository
	scope        ScopeChecker
	// Preview and validate (preview.go).
	sampler      SubjectSampler
	evaluator    StepEvaluator
	integrations IntegrationLookup
	stepUp       shared.RecentAuthGate
	users        UserDirectory
	executor     *WorkflowExecutor
	auditService *auditapp.AuditService
	logger       *logger.Logger

	// Manual runs (manual_run.go).
	authorizer StepAuthorizer
	findings   FindingReader
	assets     AssetReader
}

// WorkflowServiceOption is a functional option for WorkflowService.
type WorkflowServiceOption func(*WorkflowService)

// WithWorkflowAuditService sets the audit service for WorkflowService.
func WithWorkflowAuditService(auditService *auditapp.AuditService) WorkflowServiceOption {
	return func(s *WorkflowService) {
		s.auditService = auditService
	}
}

// WithWorkflowExecutor sets the workflow executor for WorkflowService.
func WithWorkflowExecutor(executor *WorkflowExecutor) WorkflowServiceOption {
	return func(s *WorkflowService) {
		s.executor = executor
	}
}

// NewWorkflowService creates a new WorkflowService.
func NewWorkflowService(
	workflowRepo automationdom.WorkflowRepository,
	nodeRepo automationdom.NodeRepository,
	edgeRepo automationdom.EdgeRepository,
	runRepo automationdom.RunRepository,
	nodeRunRepo automationdom.NodeRunRepository,
	log *logger.Logger,
	opts ...WorkflowServiceOption,
) *WorkflowService {
	s := &WorkflowService{
		workflowRepo: workflowRepo,
		nodeRepo:     nodeRepo,
		edgeRepo:     edgeRepo,
		runRepo:      runRepo,
		nodeRunRepo:  nodeRunRepo,
		logger:       log.With("service", "workflow"),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// logAudit logs an audit event if audit service is configured.
func (s *WorkflowService) logAudit(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) {
	if s.auditService == nil {
		return
	}
	if err := s.auditService.LogEvent(ctx, actx, event); err != nil {
		s.logger.Error("failed to log audit event", "error", err, "action", event.Action)
	}
}

// takeOwnership makes the member who makes an automation act (publishing a
// version, or switching it on) its owner: event runs act as the owner
// (authz.go), so the automation never acts with the permissions or data
// scope of someone who did not decide that it acts. Editing the draft does
// not change the owner: a draft runs only in simulate, and nothing the editor
// changes acts before someone publishes it. Internal calls (no user) keep the
// owner.
func (s *WorkflowService) takeOwnership(ctx context.Context, w *automationdom.Workflow, userID shared.ID) error {
	if userID.IsZero() || (w.CreatedBy != nil && *w.CreatedBy == userID) {
		return nil
	}
	setter, ok := s.workflowRepo.(automationdom.OwnerSetter)
	if !ok {
		return fmt.Errorf("failed to record the workflow owner: repository cannot set it")
	}
	if err := setter.SetOwner(ctx, w.TenantID, w.ID, userID); err != nil {
		return fmt.Errorf("failed to record the workflow owner: %w", err)
	}
	w.SetCreatedBy(userID)
	return nil
}

// --------------------------------------------------------------------------
// Workflow CRUD
// --------------------------------------------------------------------------

// CreateWorkflowInput represents input for creating a workflow.
type CreateWorkflowInput struct {
	TenantID    shared.ID
	UserID      shared.ID
	Name        string
	Description string
	Tags        []string
	// MaxChangesPerRun caps one live run's changes (0: the default).
	MaxChangesPerRun int
	Nodes            []CreateNodeInput
	Edges            []CreateEdgeInput
}

// CreateNodeInput represents input for creating a workflow node.
type CreateNodeInput struct {
	NodeKey     string
	NodeType    automationdom.NodeType
	Name        string
	Description string
	UIPositionX float64
	UIPositionY float64
	Config      automationdom.NodeConfig
}

// CreateEdgeInput represents input for creating a workflow edge.
type CreateEdgeInput struct {
	SourceNodeKey string
	TargetNodeKey string
	SourceHandle  string
	Label         string
}

// CreateWorkflow creates a new workflow with its nodes and edges.
func (s *WorkflowService) CreateWorkflow(ctx context.Context, input CreateWorkflowInput) (*automationdom.Workflow, error) {
	// Create workflow entity
	w, err := automationdom.NewWorkflow(input.TenantID, input.Name, input.Description)
	if err != nil {
		return nil, err
	}

	if !input.UserID.IsZero() {
		w.SetCreatedBy(input.UserID)
	}

	if input.Tags != nil {
		w.Tags = input.Tags
	}
	if err := automationdom.ValidateMaxChanges(input.MaxChangesPerRun); err != nil {
		return nil, err
	}
	w.MaxChangesPerRun = input.MaxChangesPerRun

	// Refuse trigger/action types the platform does not execute and an
	// invalid graph (cycle, unreachable node, edge into a trigger), before
	// any write.
	if err := validateSupportedNodeInputs(input.Nodes); err != nil {
		return nil, err
	}
	if err := validateGraphInputs(input.Nodes, input.Edges); err != nil {
		return nil, err
	}

	// Create workflow
	if err := s.workflowRepo.Create(ctx, w); err != nil {
		return nil, fmt.Errorf("failed to create workflow: %w", err)
	}

	// Create nodes
	for _, nodeInput := range input.Nodes {
		node, err := automationdom.NewNode(w.ID, nodeInput.NodeKey, nodeInput.NodeType, nodeInput.Name)
		if err != nil {
			return nil, fmt.Errorf("failed to create node %s: %w", nodeInput.NodeKey, err)
		}
		node.SetDescription(nodeInput.Description)
		node.SetUIPosition(nodeInput.UIPositionX, nodeInput.UIPositionY)
		node.Config = nodeInput.Config

		if err := s.nodeRepo.Create(ctx, node); err != nil {
			return nil, fmt.Errorf("failed to save node %s: %w", nodeInput.NodeKey, err)
		}
		w.Nodes = append(w.Nodes, node)
	}

	// Create edges
	for _, edgeInput := range input.Edges {
		edge, err := automationdom.NewEdge(w.ID, edgeInput.SourceNodeKey, edgeInput.TargetNodeKey)
		if err != nil {
			return nil, fmt.Errorf("failed to create edge: %w", err)
		}
		edge.SetSourceHandle(edgeInput.SourceHandle)
		edge.SetLabel(edgeInput.Label)

		if err := s.edgeRepo.Create(ctx, edge); err != nil {
			return nil, fmt.Errorf("failed to save edge: %w", err)
		}
		w.Edges = append(w.Edges, edge)
	}

	// Validate graph
	if err := w.ValidateGraph(); err != nil {
		// Rollback: delete the workflow (cascades to nodes/edges)
		if delErr := s.workflowRepo.Delete(ctx, w.ID); delErr != nil {
			return nil, errors.Join(err, fmt.Errorf("remove invalid workflow: %w", delErr))
		}
		return nil, err
	}

	// Audit log
	s.logAudit(ctx, auditapp.AuditContext{TenantID: input.TenantID.String(), ActorID: input.UserID.String()},
		auditapp.NewSuccessEvent(audit.ActionWorkflowCreated, audit.ResourceTypeWorkflow, w.ID.String()).
			WithResourceName(w.Name).
			WithMessage(fmt.Sprintf("Workflow '%s' created with %d nodes", w.Name, len(w.Nodes))))

	return w, nil
}

// GetWorkflow retrieves a workflow by ID with its graph.
func (s *WorkflowService) GetWorkflow(ctx context.Context, tenantID, workflowID shared.ID) (*automationdom.Workflow, error) {
	// Verify workflow belongs to tenant
	_, err := s.workflowRepo.GetByTenantAndID(ctx, tenantID, workflowID)
	if err != nil {
		return nil, err
	}

	// Load graph
	return s.workflowRepo.GetWithGraph(ctx, workflowID)
}

// ListWorkflowsInput represents input for listing workflows.
type ListWorkflowsInput struct {
	TenantID shared.ID
	IsActive *bool
	Tags     []string
	Search   string
	Page     int
	PerPage  int
}

// ListWorkflows lists workflows with filters.
func (s *WorkflowService) ListWorkflows(ctx context.Context, input ListWorkflowsInput) (pagination.Result[*automationdom.Workflow], error) {
	filter := automationdom.WorkflowFilter{
		TenantID: &input.TenantID,
		IsActive: input.IsActive,
		Tags:     input.Tags,
		Search:   input.Search,
	}

	page := pagination.Pagination{
		Page:    input.Page,
		PerPage: input.PerPage,
	}
	if page.Page < 1 {
		page.Page = 1
	}
	if page.PerPage < 1 {
		page.PerPage = 20
	}

	return s.workflowRepo.List(ctx, filter, page)
}

// UpdateWorkflowInput represents input for updating a workflow.
type UpdateWorkflowInput struct {
	TenantID    shared.ID
	UserID      shared.ID
	WorkflowID  shared.ID
	Name        *string
	Description *string
	Tags        []string
	IsActive    *bool
	// MaxChangesPerRun sets the draft's change cap (published with the next
	// version; above the default it makes the automation high risk).
	MaxChangesPerRun *int
}

// UpdateWorkflow updates a workflow.
func (s *WorkflowService) UpdateWorkflow(ctx context.Context, input UpdateWorkflowInput) (*automationdom.Workflow, error) {
	w, err := s.workflowRepo.GetByTenantAndID(ctx, input.TenantID, input.WorkflowID)
	if err != nil {
		return nil, err
	}

	if input.Name != nil {
		w.Name = *input.Name
	}
	if input.Description != nil {
		w.Description = *input.Description
	}
	if input.Tags != nil {
		w.Tags = input.Tags
	}
	if input.MaxChangesPerRun != nil {
		if err := automationdom.ValidateMaxChanges(*input.MaxChangesPerRun); err != nil {
			return nil, err
		}
		// The cap is part of the version: a new one withdraws a request
		// waiting for approval (withdrawRequestIfChanged).
		if *input.MaxChangesPerRun != w.MaxChangesPerRun && s.versions != nil {
			if err := s.versions.RetirePending(ctx, input.TenantID, input.WorkflowID); err != nil {
				return nil, err
			}
		}
		w.MaxChangesPerRun = *input.MaxChangesPerRun
	}

	// Track activation changes for audit
	var activationChange string
	if input.IsActive != nil {
		if *input.IsActive && !w.IsActive {
			// A simulate automation runs its draft: a draft that uses a
			// type the platform does not have stays readable, but cannot be
			// switched on, nor can one with a cycle or a node no trigger
			// reaches (possible when it was built one node and edge at a
			// time). A live one runs its published version, checked when it
			// was published.
			if w.Mode != automationdom.ModeLive {
				full, err := s.workflowRepo.GetWithGraph(ctx, w.ID)
				if err != nil {
					return nil, fmt.Errorf("failed to load workflow graph: %w", err)
				}
				if err := full.ValidateSupported(); err != nil {
					return nil, err
				}
				if err := full.ValidateTopology(); err != nil {
					return nil, err
				}
			}
			w.Activate()
			activationChange = "activated"
		} else if !*input.IsActive && w.IsActive {
			w.Deactivate()
			activationChange = "deactivated"
		}
	}

	if err := s.workflowRepo.Update(ctx, w); err != nil {
		return nil, fmt.Errorf("failed to update workflow: %w", err)
	}
	// Switching it on: the member who did becomes the owner its event runs
	// act as.
	if activationChange == "activated" {
		if err := s.takeOwnership(ctx, w, input.UserID); err != nil {
			return nil, err
		}
	}

	// Audit log
	if activationChange != "" {
		action := audit.ActionWorkflowActivated
		if activationChange == "deactivated" {
			action = audit.ActionWorkflowDeactivated
		}
		s.logAudit(ctx, auditapp.AuditContext{TenantID: input.TenantID.String(), ActorID: input.UserID.String()},
			auditapp.NewSuccessEvent(action, audit.ResourceTypeWorkflow, w.ID.String()).
				WithResourceName(w.Name).
				WithMessage(fmt.Sprintf("Workflow '%s' %s", w.Name, activationChange)))
	} else {
		s.logAudit(ctx, auditapp.AuditContext{TenantID: input.TenantID.String(), ActorID: input.UserID.String()},
			auditapp.NewSuccessEvent(audit.ActionWorkflowUpdated, audit.ResourceTypeWorkflow, w.ID.String()).
				WithResourceName(w.Name).
				WithMessage(fmt.Sprintf("Workflow '%s' updated", w.Name)))
	}

	return w, nil
}

// UpdateWorkflowGraphInput represents input for updating a workflow's graph (nodes and edges).
type UpdateWorkflowGraphInput struct {
	TenantID    shared.ID
	UserID      shared.ID
	WorkflowID  shared.ID
	Name        *string           // Optional: update name
	Description *string           // Optional: update description
	Tags        []string          // Optional: update tags (nil = no change)
	Nodes       []CreateNodeInput // Required: new nodes (replaces all existing)
	Edges       []CreateEdgeInput // Required: new edges (replaces all existing)
}

// UpdateWorkflowGraph atomically replaces a workflow's graph (nodes and edges).
// This is a complete replacement operation - all existing nodes/edges are deleted
// and new ones are created in a single atomic operation.
func (s *WorkflowService) UpdateWorkflowGraph(ctx context.Context, input UpdateWorkflowGraphInput) (*automationdom.Workflow, error) {
	// Verify workflow exists and belongs to tenant
	w, err := s.workflowRepo.GetByTenantAndID(ctx, input.TenantID, input.WorkflowID)
	if err != nil {
		return nil, err
	}

	// A run of the draft (simulate) reads the graph as it starts: the draft
	// cannot be replaced under a waiting or running one. Live runs execute
	// their pinned version and do not block an edit.
	activeCount, err := s.countActiveDraftRuns(ctx, input.TenantID, input.WorkflowID)
	if err != nil {
		return nil, fmt.Errorf("failed to check active runs: %w", err)
	}
	if activeCount > 0 {
		return nil, shared.NewDomainError("ACTIVE_RUNS_EXIST", "cannot update the draft while a simulate run of it is waiting or running", shared.ErrValidation)
	}

	// Refuse trigger/action types the platform does not execute and an
	// invalid graph, before the existing graph is deleted.
	if err := validateSupportedNodeInputs(input.Nodes); err != nil {
		return nil, err
	}
	if err := validateGraphInputs(input.Nodes, input.Edges); err != nil {
		return nil, err
	}

	// Update metadata if provided
	if input.Name != nil {
		w.Name = *input.Name
	}
	if input.Description != nil {
		w.Description = *input.Description
	}
	if input.Tags != nil {
		w.Tags = input.Tags
	}
	// The new graph holds only known types and allowed status targets: the
	// platform's reason no longer applies (the automation stays off until someone switches it on).
	if w.DisabledReason == automationdom.DisabledReasonRemovedType || w.DisabledReason == automationdom.DisabledReasonStatusNotAllowed {
		w.DisabledReason = ""
	}

	// A request waiting for approval is withdrawn before the graph is
	// replaced by one that does something else (withdrawRequestIfChanged).
	if s.versions != nil && s.draftDigest(ctx, input.TenantID, input.WorkflowID) != graphInputsDigest(w, input.Nodes, input.Edges) {
		if err := s.versions.RetirePending(ctx, input.TenantID, input.WorkflowID); err != nil {
			return nil, err
		}
	}

	// Delete existing edges first (FK constraint)
	if err := s.edgeRepo.DeleteByWorkflowID(ctx, input.WorkflowID); err != nil {
		return nil, fmt.Errorf("failed to delete existing edges: %w", err)
	}

	// Delete existing nodes
	if err := s.nodeRepo.DeleteByWorkflowID(ctx, input.WorkflowID); err != nil {
		return nil, fmt.Errorf("failed to delete existing nodes: %w", err)
	}

	// Clear the in-memory slices
	w.Nodes = nil
	w.Edges = nil

	// Create new nodes
	for _, nodeInput := range input.Nodes {
		node, err := automationdom.NewNode(w.ID, nodeInput.NodeKey, nodeInput.NodeType, nodeInput.Name)
		if err != nil {
			return nil, fmt.Errorf("failed to create node %s: %w", nodeInput.NodeKey, err)
		}
		node.SetDescription(nodeInput.Description)
		node.SetUIPosition(nodeInput.UIPositionX, nodeInput.UIPositionY)
		node.Config = nodeInput.Config

		if err := s.nodeRepo.Create(ctx, node); err != nil {
			return nil, fmt.Errorf("failed to save node %s: %w", nodeInput.NodeKey, err)
		}
		w.Nodes = append(w.Nodes, node)
	}

	// Create new edges
	for _, edgeInput := range input.Edges {
		edge, err := automationdom.NewEdge(w.ID, edgeInput.SourceNodeKey, edgeInput.TargetNodeKey)
		if err != nil {
			return nil, fmt.Errorf("failed to create edge: %w", err)
		}
		edge.SetSourceHandle(edgeInput.SourceHandle)
		edge.SetLabel(edgeInput.Label)

		if err := s.edgeRepo.Create(ctx, edge); err != nil {
			return nil, fmt.Errorf("failed to save edge: %w", err)
		}
		w.Edges = append(w.Edges, edge)
	}

	// Validate the new graph
	if err := w.ValidateGraph(); err != nil {
		// Known limitation: graph deletion and re-creation are not wrapped in a single
		// transaction. If validation fails here, the workflow may be in an inconsistent state.
		// Acceptable risk for MVP — the admin can re-save the workflow to fix it.
		return nil, fmt.Errorf("graph validation failed: %w", err)
	}

	// Update workflow metadata. The owner does not change: the draft acts
	// only once someone publishes it.
	if err := s.workflowRepo.Update(ctx, w); err != nil {
		return nil, fmt.Errorf("failed to update workflow: %w", err)
	}

	// Audit log
	s.logAudit(ctx, auditapp.AuditContext{TenantID: input.TenantID.String(), ActorID: input.UserID.String()},
		auditapp.NewSuccessEvent(audit.ActionWorkflowUpdated, audit.ResourceTypeWorkflow, w.ID.String()).
			WithResourceName(w.Name).
			WithMessage(fmt.Sprintf("Workflow '%s' graph updated with %d nodes and %d edges", w.Name, len(w.Nodes), len(w.Edges))))

	return w, nil
}

// DeleteWorkflow deletes a workflow and all its nodes/edges.
func (s *WorkflowService) DeleteWorkflow(ctx context.Context, tenantID, userID, workflowID shared.ID) error {
	w, err := s.workflowRepo.GetByTenantAndID(ctx, tenantID, workflowID)
	if err != nil {
		return err
	}

	workflowName := w.Name

	// Check for active runs
	activeCount, err := s.runRepo.CountActiveByWorkflowID(ctx, workflowID)
	if err != nil {
		return fmt.Errorf("failed to check active runs: %w", err)
	}
	if activeCount > 0 {
		return shared.NewDomainError("ACTIVE_RUNS_EXIST", "cannot delete workflow with active runs", shared.ErrValidation)
	}

	// Delete edges first (FK constraint)
	if err := s.edgeRepo.DeleteByWorkflowID(ctx, workflowID); err != nil {
		return fmt.Errorf("failed to delete edges: %w", err)
	}

	// Delete nodes
	if err := s.nodeRepo.DeleteByWorkflowID(ctx, workflowID); err != nil {
		return fmt.Errorf("failed to delete nodes: %w", err)
	}

	// Delete workflow
	if err := s.workflowRepo.Delete(ctx, workflowID); err != nil {
		return fmt.Errorf("failed to delete workflow: %w", err)
	}

	// Audit log
	s.logAudit(ctx, auditapp.AuditContext{TenantID: tenantID.String(), ActorID: userID.String()},
		auditapp.NewSuccessEvent(audit.ActionWorkflowDeleted, audit.ResourceTypeWorkflow, workflowID.String()).
			WithResourceName(workflowName).
			WithMessage(fmt.Sprintf("Workflow '%s' deleted", workflowName)))

	return nil
}

// --------------------------------------------------------------------------
// Node Management
// --------------------------------------------------------------------------

// AddNodeInput represents input for adding a node.
type AddNodeInput struct {
	TenantID    shared.ID
	UserID      shared.ID
	WorkflowID  shared.ID
	NodeKey     string
	NodeType    automationdom.NodeType
	Name        string
	Description string
	UIPositionX float64
	UIPositionY float64
	Config      automationdom.NodeConfig
}

// AddNode adds a node to a workflow.
func (s *WorkflowService) AddNode(ctx context.Context, input AddNodeInput) (*automationdom.Node, error) {
	// Verify workflow exists and belongs to tenant
	w, err := s.workflowRepo.GetByTenantAndID(ctx, input.TenantID, input.WorkflowID)
	if err != nil {
		return nil, err
	}

	if err := validateNodeConfigs(input.Config); err != nil {
		return nil, err
	}
	before := s.draftDigest(ctx, input.TenantID, input.WorkflowID)

	node, err := automationdom.NewNode(w.ID, input.NodeKey, input.NodeType, input.Name)
	if err != nil {
		return nil, err
	}
	node.SetDescription(input.Description)
	node.SetUIPosition(input.UIPositionX, input.UIPositionY)
	node.Config = input.Config

	if err := s.nodeRepo.Create(ctx, node); err != nil {
		return nil, fmt.Errorf("failed to create node: %w", err)
	}
	if err := s.withdrawRequestIfChanged(ctx, input.TenantID, input.WorkflowID, before); err != nil {
		return nil, err
	}

	return node, nil
}

// UpdateNodeInput represents input for updating a node.
type UpdateNodeInput struct {
	TenantID    shared.ID
	UserID      shared.ID
	WorkflowID  shared.ID
	NodeID      shared.ID
	Name        *string
	Description *string
	UIPositionX *float64
	UIPositionY *float64
	Config      *automationdom.NodeConfig
}

// UpdateNode updates a workflow node.
func (s *WorkflowService) UpdateNode(ctx context.Context, input UpdateNodeInput) (*automationdom.Node, error) {
	// Verify workflow belongs to tenant
	if _, err := s.workflowRepo.GetByTenantAndID(ctx, input.TenantID, input.WorkflowID); err != nil {
		return nil, err
	}

	node, err := s.nodeRepo.GetByID(ctx, input.NodeID)
	if err != nil {
		return nil, err
	}

	// Verify node belongs to workflow
	if node.WorkflowID != input.WorkflowID {
		return nil, shared.ErrNotFound
	}
	before := s.draftDigest(ctx, input.TenantID, input.WorkflowID)

	if input.Name != nil {
		node.Name = *input.Name
	}
	if input.Description != nil {
		node.Description = *input.Description
	}
	if input.UIPositionX != nil && input.UIPositionY != nil {
		node.SetUIPosition(*input.UIPositionX, *input.UIPositionY)
	}
	if input.Config != nil {
		if err := validateNodeConfigs(*input.Config); err != nil {
			return nil, err
		}
		node.Config = *input.Config
	}

	if err := s.nodeRepo.Update(ctx, node); err != nil {
		return nil, fmt.Errorf("failed to update node: %w", err)
	}
	if err := s.withdrawRequestIfChanged(ctx, input.TenantID, input.WorkflowID, before); err != nil {
		return nil, err
	}

	return node, nil
}

// DeleteNode deletes a node from a workflow's draft.
func (s *WorkflowService) DeleteNode(ctx context.Context, tenantID, _, workflowID, nodeID shared.ID) error {
	// Verify workflow belongs to tenant
	if _, err := s.workflowRepo.GetByTenantAndID(ctx, tenantID, workflowID); err != nil {
		return err
	}

	node, err := s.nodeRepo.GetByID(ctx, nodeID)
	if err != nil {
		return err
	}

	// Verify node belongs to workflow
	if node.WorkflowID != workflowID {
		return shared.ErrNotFound
	}
	before := s.draftDigest(ctx, tenantID, workflowID)

	if err := s.nodeRepo.Delete(ctx, nodeID); err != nil {
		return err
	}
	return s.withdrawRequestIfChanged(ctx, tenantID, workflowID, before)
}

// --------------------------------------------------------------------------
// Edge Management
// --------------------------------------------------------------------------

// AddEdgeInput represents input for adding an edge.
type AddEdgeInput struct {
	TenantID      shared.ID
	UserID        shared.ID
	WorkflowID    shared.ID
	SourceNodeKey string
	TargetNodeKey string
	SourceHandle  string
	Label         string
}

// AddEdge adds an edge to a workflow.
func (s *WorkflowService) AddEdge(ctx context.Context, input AddEdgeInput) (*automationdom.Edge, error) {
	// Verify workflow belongs to tenant
	w, err := s.workflowRepo.GetByTenantAndID(ctx, input.TenantID, input.WorkflowID)
	if err != nil {
		return nil, err
	}

	// Verify nodes exist
	_, err = s.nodeRepo.GetByKey(ctx, w.ID, input.SourceNodeKey)
	if err != nil {
		return nil, shared.NewDomainError("INVALID_SOURCE_NODE", "source node not found", shared.ErrValidation)
	}

	_, err = s.nodeRepo.GetByKey(ctx, w.ID, input.TargetNodeKey)
	if err != nil {
		return nil, shared.NewDomainError("INVALID_TARGET_NODE", "target node not found", shared.ErrValidation)
	}

	edge, err := automationdom.NewEdge(w.ID, input.SourceNodeKey, input.TargetNodeKey)
	if err != nil {
		return nil, err
	}
	edge.SetSourceHandle(input.SourceHandle)
	edge.SetLabel(input.Label)

	// The new edge must not end at a trigger, leave a condition without a
	// yes/no handle, or close a cycle (a run would never end).
	full, err := s.workflowRepo.GetWithGraph(ctx, w.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to load workflow graph: %w", err)
	}
	if err := full.ValidateNewEdge(edge); err != nil {
		return nil, err
	}
	before := automationdom.DefinitionOf(full).Digest()

	if err := s.edgeRepo.Create(ctx, edge); err != nil {
		return nil, fmt.Errorf("failed to create edge: %w", err)
	}
	if err := s.withdrawRequestIfChanged(ctx, input.TenantID, input.WorkflowID, before); err != nil {
		return nil, err
	}

	return edge, nil
}

// DeleteEdge deletes an edge from a workflow's draft.
func (s *WorkflowService) DeleteEdge(ctx context.Context, tenantID, _, workflowID, edgeID shared.ID) error {
	// Verify workflow belongs to tenant
	if _, err := s.workflowRepo.GetByTenantAndID(ctx, tenantID, workflowID); err != nil {
		return err
	}

	edge, err := s.edgeRepo.GetByID(ctx, edgeID)
	if err != nil {
		return err
	}

	// Verify edge belongs to workflow
	if edge.WorkflowID != workflowID {
		return shared.ErrNotFound
	}
	before := s.draftDigest(ctx, tenantID, workflowID)

	if err := s.edgeRepo.Delete(ctx, edgeID); err != nil {
		return err
	}
	return s.withdrawRequestIfChanged(ctx, tenantID, workflowID, before)
}

// --------------------------------------------------------------------------
// Workflow Execution
// --------------------------------------------------------------------------

// TriggerWorkflowInput represents input for triggering a workflow.
type TriggerWorkflowInput struct {
	TenantID    shared.ID
	UserID      shared.ID
	WorkflowID  shared.ID
	TriggerType automationdom.TriggerType
	TriggerData map[string]any
	// SubjectID is the finding or asset the run is about (nil for none).
	SubjectID *shared.ID
	// IdempotencyKey identifies the event: a second trigger with the same
	// key for the same workflow returns automationdom.ErrRunDuplicate.
	IdempotencyKey string
	// SubjectCooldown refuses the run (automationdom.ErrRunCooldown) when the
	// workflow already ran for this subject and trigger type within
	// SubjectCooldown (loop_guard.go).
	SubjectCooldown bool
}

// TriggerWorkflow triggers a workflow execution.
func (s *WorkflowService) TriggerWorkflow(ctx context.Context, input TriggerWorkflowInput) (*automationdom.Run, error) {
	// Load workflow with graph
	w, err := s.workflowRepo.GetWithGraph(ctx, input.WorkflowID)
	if err != nil {
		return nil, err
	}

	// Verify tenant
	if w.TenantID != input.TenantID {
		return nil, shared.ErrNotFound
	}

	// Check if workflow is active
	if !w.IsActive {
		return nil, shared.NewDomainError("WORKFLOW_INACTIVE", "workflow is not active", shared.ErrValidation)
	}

	if input.SubjectCooldown && input.SubjectID != nil {
		if recent, ok := s.runRepo.(automationdom.RecentSubjectRunChecker); ok {
			found, err := recent.HasRecentSubjectRun(ctx, input.TenantID, input.WorkflowID, *input.SubjectID,
				input.TriggerType, time.Now().Add(-SubjectCooldown))
			if err != nil {
				return nil, fmt.Errorf("check the subject cooldown: %w", err)
			}
			if found {
				return nil, automationdom.ErrRunCooldown
			}
		}
	}

	// A live automation runs its published version, a simulate one its
	// draft (versions.go).
	graph, mode, version, err := s.runGraph(ctx, w)
	if err != nil {
		return nil, err
	}

	// Create run
	run, err := automationdom.NewRun(input.WorkflowID, input.TenantID, input.TriggerType, input.TriggerData)
	if err != nil {
		return nil, err
	}
	run.Mode = mode
	if version != nil {
		run.VersionID = &version.ID
	}

	if !input.UserID.IsZero() {
		run.SetTriggeredBy(input.UserID)
	}
	// A run always records the finding or asset its trigger names, so reads
	// of it follow the data scope (run_view.go).
	subject := input.SubjectID
	if subject == nil {
		if id, err := shared.IDFromString(subjectFromTrigger(input.TriggerData)); err == nil {
			subject = &id
		}
	}
	run.SetSubject(subject, input.IdempotencyKey)

	run.TotalNodes = len(graph.Nodes)

	// FIXED: Use atomic CreateRunIfUnderLimit to prevent race conditions
	// This atomically checks concurrent run limits AND creates the run in a single transaction.
	// Previously, the check-then-create pattern allowed race conditions where multiple
	// concurrent triggers could bypass the limits (TOCTOU vulnerability).
	if err := s.runRepo.CreateRunIfUnderLimit(ctx, run, MaxConcurrentWorkflowRunsPerWorkflow, MaxConcurrentWorkflowRunsPerTenant); err != nil {
		return nil, err
	}

	// Create node runs for all nodes of the graph the run executes
	for _, node := range graph.Nodes {
		nodeRun, err := automationdom.NewNodeRun(run.ID, node.ID, node.NodeKey, node.NodeType)
		if err != nil {
			return nil, fmt.Errorf("failed to create node run for %s: %w", node.NodeKey, err)
		}

		if err := s.nodeRunRepo.Create(ctx, nodeRun); err != nil {
			return nil, fmt.Errorf("failed to save node run for %s: %w", node.NodeKey, err)
		}

		run.NodeRuns = append(run.NodeRuns, nodeRun)
	}

	// Audit log
	s.logAudit(ctx, auditapp.AuditContext{TenantID: input.TenantID.String(), ActorID: input.UserID.String()},
		auditapp.NewSuccessEvent(audit.ActionWorkflowRunTriggered, audit.ResourceTypeWorkflowRun, run.ID.String()).
			WithResourceName(w.Name).
			WithMessage(fmt.Sprintf("Workflow '%s' triggered", w.Name)).
			WithMetadata("trigger_type", string(input.TriggerType)).
			WithMetadata("mode", string(mode)).
			WithMetadata("workflow_id", w.ID.String()))

	// Execute workflow asynchronously with tenant context for isolation
	if s.executor != nil {
		s.executor.ExecuteAsyncWithTenant(run.ID, input.TenantID)
	}

	return run, nil
}

// GetRun retrieves a workflow run with its node runs.
func (s *WorkflowService) GetRun(ctx context.Context, tenantID, runID shared.ID) (*automationdom.Run, error) {
	run, err := s.runRepo.GetByTenantAndID(ctx, tenantID, runID)
	if err != nil {
		return nil, err
	}

	return s.runRepo.GetWithNodeRuns(ctx, run.ID)
}

// ListWorkflowRunsInput represents input for listing workflow runs.
type ListWorkflowRunsInput struct {
	TenantID   shared.ID
	WorkflowID *shared.ID
	Status     *automationdom.RunStatus
	Mode       *automationdom.Mode
	// scope, when set, keeps runs whose subject is inside it (run_view.go).
	scope   *shared.DataScope
	Page    int
	PerPage int
}

// ListRuns lists workflow runs.
func (s *WorkflowService) ListRuns(ctx context.Context, input ListWorkflowRunsInput) (pagination.Result[*automationdom.Run], error) {
	filter := automationdom.RunFilter{
		TenantID:   &input.TenantID,
		WorkflowID: input.WorkflowID,
		Status:     input.Status,
		Mode:       input.Mode,
		Scope:      input.scope,
	}

	page := pagination.Pagination{
		Page:    input.Page,
		PerPage: input.PerPage,
	}
	if page.Page < 1 {
		page.Page = 1
	}
	if page.PerPage < 1 {
		page.PerPage = 20
	}

	return s.runRepo.List(ctx, filter, page)
}

// CancelRun cancels a running workflow.
func (s *WorkflowService) CancelRun(ctx context.Context, tenantID, userID, runID shared.ID) error {
	run, err := s.runRepo.GetByTenantAndID(ctx, tenantID, runID)
	if err != nil {
		return err
	}

	if run.Status == automationdom.RunStatusCanceled {
		// Canceling again is the same cancel: close anything left open.
		s.skipOpenNodeRuns(ctx, tenantID, runID)
		return nil
	}
	if run.Status.IsTerminal() {
		return shared.NewDomainError("INVALID_STATUS", "run is already in terminal state", shared.ErrValidation)
	}

	run.Cancel()

	// The update refuses a run that finished meanwhile, so a cancel never
	// turns a completed run into a canceled one.
	if err := s.runRepo.Update(ctx, run); err != nil {
		if errors.Is(err, automationdom.ErrRunAlreadyFinished) {
			return shared.NewDomainError("INVALID_STATUS", "run is already in terminal state", shared.ErrValidation)
		}
		return fmt.Errorf("failed to cancel run: %w", err)
	}

	// Its pending and running steps end now. The executor sees the run
	// canceled before its next step and stops; a step it then tries to
	// start or finish is refused (a finished node run never changes).
	skipped := s.skipOpenNodeRuns(ctx, tenantID, runID)

	// Audit log
	s.logAudit(ctx, auditapp.AuditContext{TenantID: tenantID.String(), ActorID: userID.String()},
		auditapp.NewSuccessEvent(audit.ActionWorkflowRunCanceled, audit.ResourceTypeWorkflowRun, runID.String()).
			WithMessage("Workflow run canceled").
			WithMetadata("workflow_id", run.WorkflowID.String()).
			WithMetadata("skipped_steps", skipped))

	return nil
}

// skipOpenNodeRuns ends the open steps of a canceled run (best effort: the
// run is canceled either way, and canceling again retries this).
func (s *WorkflowService) skipOpenNodeRuns(ctx context.Context, tenantID, runID shared.ID) int64 {
	c, ok := s.nodeRunRepo.(automationdom.NodeRunCanceler)
	if !ok {
		return 0
	}
	n, err := c.SkipOpenNodeRuns(ctx, tenantID, runID)
	if err != nil {
		s.logger.Warn("failed to close the canceled run's steps", "run_id", runID.String(), "error", err)
		return 0
	}
	return n
}

// countActiveDraftRuns counts the waiting and running simulate runs of a
// workflow (all its active runs when the repository cannot tell modes apart).
func (s *WorkflowService) countActiveDraftRuns(ctx context.Context, tenantID, workflowID shared.ID) (int, error) {
	if c, ok := s.runRepo.(automationdom.DraftRunCounter); ok {
		return c.CountActiveDraftRuns(ctx, tenantID, workflowID)
	}
	return s.runRepo.CountActiveByWorkflowID(ctx, workflowID)
}

// validateGraphInputs builds the graph from the inputs in memory and runs
// the domain graph checks (unique keys, known edge ends, a trigger, no
// edge into a trigger, condition handles, no cycle, every node reached
// from a trigger), so an invalid graph is refused before anything is written.
func validateGraphInputs(nodes []CreateNodeInput, edges []CreateEdgeInput) error {
	trial := &automationdom.Workflow{}
	for _, n := range nodes {
		node, err := automationdom.NewNode(shared.ID{}, n.NodeKey, n.NodeType, n.Name)
		if err != nil {
			return fmt.Errorf("node %s: %w", n.NodeKey, err)
		}
		trial.Nodes = append(trial.Nodes, node)
	}
	for _, e := range edges {
		edge, err := automationdom.NewEdge(shared.ID{}, e.SourceNodeKey, e.TargetNodeKey)
		if err != nil {
			return err
		}
		edge.SetSourceHandle(e.SourceHandle)
		trial.Edges = append(trial.Edges, edge)
	}
	return trial.ValidateGraph()
}

// graphInputsDigest is the digest w would have with the given graph.
func graphInputsDigest(w *automationdom.Workflow, nodes []CreateNodeInput, edges []CreateEdgeInput) string {
	trial := *w
	trial.Nodes, trial.Edges = nil, nil
	for _, n := range nodes {
		trial.Nodes = append(trial.Nodes, &automationdom.Node{NodeKey: n.NodeKey, NodeType: n.NodeType, Name: n.Name, Config: n.Config})
	}
	for _, e := range edges {
		trial.Edges = append(trial.Edges, &automationdom.Edge{SourceNodeKey: e.SourceNodeKey, TargetNodeKey: e.TargetNodeKey,
			SourceHandle: e.SourceHandle, Label: e.Label})
	}
	return automationdom.DefinitionOf(&trial).Digest()
}

// validateSupportedNodeInputs refuses node inputs that use a trigger or action
// type the platform does not execute (see automationdom.ValidateSupported).
func validateSupportedNodeInputs(nodes []CreateNodeInput) error {
	configs := make([]automationdom.NodeConfig, 0, len(nodes))
	for _, n := range nodes {
		configs = append(configs, n.Config)
	}
	return validateNodeConfigs(configs...)
}

// validateNodeConfigs refuses unsupported trigger and action types and
// trigger options that would never match.
func validateNodeConfigs(configs ...automationdom.NodeConfig) error {
	if err := automationdom.ValidateSupported(configs...); err != nil {
		return err
	}
	if err := automationdom.ValidateStatusTargets(configs...); err != nil {
		return err
	}
	if err := automationdom.ValidateRequestConfigs(configs...); err != nil {
		return err
	}
	return automationdom.ValidateTriggerConfig(configs...)
}
