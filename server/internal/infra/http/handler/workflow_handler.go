package handler

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	automationsvc "github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/automation"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// WorkflowHandler handles HTTP requests for workflows.
type WorkflowHandler struct {
	service   *automationsvc.WorkflowService
	validator *validator.Validator
	logger    *logger.Logger
}

// NewWorkflowHandler creates a new WorkflowHandler.
func NewWorkflowHandler(service *automationsvc.WorkflowService, v *validator.Validator, log *logger.Logger) *WorkflowHandler {
	return &WorkflowHandler{
		service:   service,
		validator: v,
		logger:    log.With("handler", "workflow"),
	}
}

// --- Workflow Request/Response Types ---

// CreateWorkflowRequest represents the request body for creating a workflow.
type CreateWorkflowRequest struct {
	Name        string              `json:"name" validate:"required,min=1,max=255"`
	Description string              `json:"description" validate:"max=1000"`
	Tags        []string            `json:"tags" validate:"max=10,dive,max=50"`
	Nodes       []NodeRequest       `json:"nodes" validate:"min=1,max=50,dive"`
	Edges       []CreateEdgeRequest `json:"edges" validate:"max=100,dive"`
	// MaxChangesPerRun caps one live run's changes (0 or absent: 250; at
	// most 1,000; above 250 the automation is high risk).
	MaxChangesPerRun int `json:"max_changes_per_run" validate:"min=0,max=1000"`
}

// NodeRequest represents a node in the workflow request.
type NodeRequest struct {
	NodeKey     string                     `json:"node_key" validate:"required,min=1,max=100"`
	NodeType    string                     `json:"node_type" validate:"required,oneof=trigger condition action notification"`
	Name        string                     `json:"name" validate:"required,min=1,max=255"`
	Description string                     `json:"description" validate:"max=1000"`
	UIPosition  *WorkflowUIPositionRequest `json:"ui_position"`
	Config      *NodeConfigRequest         `json:"config"`
}

// WorkflowUIPositionRequest represents a visual position in the workflow builder.
type WorkflowUIPositionRequest struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// NodeConfigRequest represents node configuration.
type NodeConfigRequest struct {
	TriggerType        string         `json:"trigger_type,omitempty"`
	TriggerConfig      map[string]any `json:"trigger_config,omitempty"`
	ConditionExpr      string         `json:"condition_expr,omitempty"`
	ActionType         string         `json:"action_type,omitempty"`
	ActionConfig       map[string]any `json:"action_config,omitempty"`
	NotificationType   string         `json:"notification_type,omitempty"`
	NotificationConfig map[string]any `json:"notification_config,omitempty"`
}

// CreateEdgeRequest represents an edge in the workflow request.
type CreateEdgeRequest struct {
	SourceNodeKey string `json:"source_node_key" validate:"required,min=1,max=100"`
	TargetNodeKey string `json:"target_node_key" validate:"required,min=1,max=100"`
	SourceHandle  string `json:"source_handle" validate:"max=50"`
	Label         string `json:"label" validate:"max=100"`
}

// WorkflowResponse represents the response for a workflow.
type WorkflowResponse struct {
	ID          string `json:"id"`
	TenantID    string `json:"tenant_id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	IsActive    bool   `json:"is_active"`
	// DisabledReason says why the platform switched the automation off
	// ("uses_removed_type"); empty when it did not.
	DisabledReason string `json:"disabled_reason,omitempty"`
	// Mode: live runs execute the published version; simulate runs execute
	// the draft and only record what they would do.
	Mode string `json:"mode"`
	// MaxChangesPerRun is the draft's change cap in force (250 by default).
	MaxChangesPerRun int `json:"max_changes_per_run"`
	// RiskClass is the class of the draft (low, elevated, high); set on the
	// single-automation answers.
	RiskClass string `json:"risk_class,omitempty"`
	// DraftChanged: the draft differs from the published version.
	DraftChanged bool `json:"draft_changed"`
	// PublishedVersion is the version live runs execute; PendingVersion the
	// newest one waiting for a second person.
	PublishedVersion *WorkflowVersionResponse `json:"published_version,omitempty"`
	PendingVersion   *WorkflowVersionResponse `json:"pending_version,omitempty"`
	Tags             []string                 `json:"tags,omitempty"`
	// Summary is the kinds of the draft's trigger and steps, in builder
	// order: what a list shows. It never carries configuration values.
	Summary        *WorkflowSummaryResponse `json:"summary,omitempty"`
	Nodes          []NodeResponse           `json:"nodes,omitempty"`
	Edges          []EdgeResponse           `json:"edges,omitempty"`
	TotalRuns      int                      `json:"total_runs"`
	SuccessfulRuns int                      `json:"successful_runs"`
	FailedRuns     int                      `json:"failed_runs"`
	LastRunID      *string                  `json:"last_run_id,omitempty"`
	LastRunAt      *string                  `json:"last_run_at,omitempty"`
	LastRunStatus  string                   `json:"last_run_status,omitempty"`
	CreatedBy      *string                  `json:"created_by,omitempty"`
	CreatedAt      string                   `json:"created_at"`
	UpdatedAt      string                   `json:"updated_at"`
	// UnsupportedFeatures lists the removed trigger, action and notification
	// types this workflow still holds ("trigger:schedule",
	// "action:http_request", ...). Such a workflow stays readable but cannot
	// be activated or saved until they are replaced. Only set when the graph
	// is loaded.
	UnsupportedFeatures []string `json:"unsupported_features,omitempty"`
	// OwnerProblem says why the platform refuses a step of the live version:
	// its runs act as the owner. Only on the single-automation answers.
	OwnerProblem *WorkflowOwnerProblem `json:"owner_problem,omitempty"`
}

// WorkflowOwnerProblem is what the owner of a live automation lacks for a step.
type WorkflowOwnerProblem struct {
	// Reason: no_owner, left or lacks_permission.
	Reason string `json:"reason"`
	// Permission is the missing one, for lacks_permission.
	Permission string `json:"permission,omitempty"`
	NodeKey    string `json:"node_key"`
	StepName   string `json:"step_name,omitempty"`
}

// NodeResponse represents a node in the workflow response.
type NodeResponse struct {
	ID          string                     `json:"id"`
	WorkflowID  string                     `json:"workflow_id"`
	NodeKey     string                     `json:"node_key"`
	NodeType    string                     `json:"node_type"`
	Name        string                     `json:"name"`
	Description string                     `json:"description,omitempty"`
	UIPosition  WorkflowUIPositionResponse `json:"ui_position"`
	Config      NodeConfigResponse         `json:"config"`
	CreatedAt   string                     `json:"created_at"`
}

// WorkflowSummaryResponse is the kinds of an automation's trigger and steps.
type WorkflowSummaryResponse struct {
	TriggerType string                 `json:"trigger_type,omitempty"`
	StepCount   int                    `json:"step_count"`
	Steps       []WorkflowStepResponse `json:"steps"`
}

// WorkflowStepResponse is one step by kind: its node type and, for an action
// or a notification, its type.
type WorkflowStepResponse struct {
	NodeType string `json:"node_type"`
	Kind     string `json:"kind,omitempty"`
}

// WorkflowUIPositionResponse represents a visual position in the response.
type WorkflowUIPositionResponse struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// NodeConfigResponse represents node configuration in the response.
type NodeConfigResponse struct {
	TriggerType        string         `json:"trigger_type,omitempty"`
	TriggerConfig      map[string]any `json:"trigger_config,omitempty"`
	ConditionExpr      string         `json:"condition_expr,omitempty"`
	ActionType         string         `json:"action_type,omitempty"`
	ActionConfig       map[string]any `json:"action_config,omitempty"`
	NotificationType   string         `json:"notification_type,omitempty"`
	NotificationConfig map[string]any `json:"notification_config,omitempty"`
}

// EdgeResponse represents an edge in the workflow response.
type EdgeResponse struct {
	ID            string `json:"id"`
	WorkflowID    string `json:"workflow_id"`
	SourceNodeKey string `json:"source_node_key"`
	TargetNodeKey string `json:"target_node_key"`
	SourceHandle  string `json:"source_handle,omitempty"`
	Label         string `json:"label,omitempty"`
	CreatedAt     string `json:"created_at"`
}

// --- Run Request/Response Types ---

// TriggerWorkflowRequest represents the request body for starting a workflow
// run by hand. The run acts as the caller, on at most one subject named by id
// (finding_id or asset_id); its data is built from the stored entity. Only
// the manual trigger type is accepted, and trigger_data is refused: a caller
// must not be able to make an automation act on an entity by forging the
// event that names it.
type TriggerWorkflowRequest struct {
	TriggerType string         `json:"trigger_type" validate:"omitempty,oneof=manual"`
	TriggerData map[string]any `json:"trigger_data"`
	FindingID   string         `json:"finding_id" validate:"omitempty,uuid"`
	AssetID     string         `json:"asset_id" validate:"omitempty,uuid"`
}

// WorkflowRunResponse represents the response for a workflow run.
type WorkflowRunResponse struct {
	ID             string            `json:"id"`
	WorkflowID     string            `json:"workflow_id"`
	TenantID       string            `json:"tenant_id"`
	TriggerType    string            `json:"trigger_type"`
	TriggerData    map[string]any    `json:"trigger_data,omitempty"`
	Status         string            `json:"status"`
	Mode           string            `json:"mode"`
	VersionID      *string           `json:"version_id,omitempty"`
	PauseReason    string            `json:"pause_reason,omitempty"`
	StartedAt      *string           `json:"started_at,omitempty"`
	CompletedAt    *string           `json:"completed_at,omitempty"`
	TotalNodes     int               `json:"total_nodes"`
	CompletedNodes int               `json:"completed_nodes"`
	FailedNodes    int               `json:"failed_nodes"`
	TriggeredBy    *string           `json:"triggered_by,omitempty"`
	ErrorMessage   string            `json:"error_message,omitempty"`
	NodeRuns       []NodeRunResponse `json:"node_runs,omitempty"`
	CreatedAt      string            `json:"created_at"`
	// Deliveries and RetainedUntil are set on GET /workflow-runs/{id}.
	Deliveries    []WorkflowDeliveryResponse `json:"deliveries,omitempty"`
	RetainedUntil *string                    `json:"retained_until,omitempty"`
}

// WorkflowDeliveryResponse is one message or ticket a step sent (live) or
// would have sent (simulate: never sent).
type WorkflowDeliveryResponse struct {
	ID          string         `json:"id"`
	NodeKey     string         `json:"node_key"`
	Channel     string         `json:"channel"`
	Target      string         `json:"target,omitempty"`
	Mode        string         `json:"mode"`
	Status      string         `json:"status"`
	Attempts    int            `json:"attempts"`
	Payload     map[string]any `json:"payload,omitempty"`
	ExternalRef string         `json:"external_ref,omitempty"`
	Error       string         `json:"error,omitempty"`
	CreatedAt   string         `json:"created_at"`
}

// NodeRunResponse represents a node run in the response.
type NodeRunResponse struct {
	ID            string         `json:"id"`
	WorkflowRunID string         `json:"workflow_run_id"`
	NodeID        string         `json:"node_id"`
	NodeKey       string         `json:"node_key"`
	NodeType      string         `json:"node_type"`
	Status        string         `json:"status"`
	Input         map[string]any `json:"input,omitempty"`
	Output        map[string]any `json:"output,omitempty"`
	StartedAt     *string        `json:"started_at,omitempty"`
	CompletedAt   *string        `json:"completed_at,omitempty"`
	ErrorMessage  string         `json:"error_message,omitempty"`
	ErrorCode     string         `json:"error_code,omitempty"`
	// Trace: subjects that reached the step, that it acted on (or would
	// act on), and per reason those it left alone.
	InCount  int            `json:"in_count"`
	OutCount int            `json:"out_count"`
	Skipped  map[string]int `json:"skipped,omitempty"`
}

// --- Workflow Handlers ---

// CreateWorkflow handles POST /api/v1/workflows
func (h *WorkflowHandler) CreateWorkflow(w http.ResponseWriter, r *http.Request) {
	var req CreateWorkflowRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	tenantID := middleware.GetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	userUUID, _ := shared.IDFromString(userID) // May be empty for service accounts

	// AuthZ: a user may only build action nodes whose underlying mutation they
	// are permitted to perform directly (AutomationsWrite alone is not enough).
	actionCfgs := make([]*NodeConfigRequest, len(req.Nodes))
	for i := range req.Nodes {
		actionCfgs[i] = req.Nodes[i].Config
	}
	if !h.requireActionPermissions(w, r, actionCfgs...) {
		return
	}

	// Convert nodes
	nodes := make([]automationsvc.CreateNodeInput, len(req.Nodes))
	for i, n := range req.Nodes {
		nodes[i] = automationsvc.CreateNodeInput{
			NodeKey:     n.NodeKey,
			NodeType:    automation.NodeType(n.NodeType),
			Name:        n.Name,
			Description: n.Description,
		}
		if n.UIPosition != nil {
			nodes[i].UIPositionX = n.UIPosition.X
			nodes[i].UIPositionY = n.UIPosition.Y
		}
		if n.Config != nil {
			nodes[i].Config = toNodeConfig(n.Config)
		}
	}

	// Convert edges
	edges := make([]automationsvc.CreateEdgeInput, len(req.Edges))
	for i, e := range req.Edges {
		edges[i] = automationsvc.CreateEdgeInput{
			SourceNodeKey: e.SourceNodeKey,
			TargetNodeKey: e.TargetNodeKey,
			SourceHandle:  e.SourceHandle,
			Label:         e.Label,
		}
	}

	input := automationsvc.CreateWorkflowInput{
		TenantID:    tenantUUID,
		UserID:      userUUID,
		Name:        req.Name,
		Description: req.Description,
		Tags:        req.Tags,
		Nodes:       nodes,
		Edges:       edges,

		MaxChangesPerRun: req.MaxChangesPerRun,
	}

	wf, err := h.service.CreateWorkflow(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(toWorkflowResponse(wf))
}

// GetWorkflow handles GET /api/v1/workflows/{id}
func (h *WorkflowHandler) GetWorkflow(w http.ResponseWriter, r *http.Request) {
	workflowID := chi.URLParam(r, "id")
	tenantID := middleware.GetTenantID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	workflowUUID, err := shared.IDFromString(workflowID)
	if err != nil {
		apierror.BadRequest("Invalid workflow ID").WriteJSON(w)
		return
	}

	h.writeWorkflowDetail(w, r, tenantUUID, workflowUUID, http.StatusOK)
}

// ListWorkflows handles GET /api/v1/workflows
func (h *WorkflowHandler) ListWorkflows(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTenantID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	var isActive *bool
	if activeStr := r.URL.Query().Get("is_active"); activeStr != "" {
		active := activeStr == queryParamTrue
		isActive = &active
	}

	paging, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	input := automationsvc.ListWorkflowsInput{
		TenantID: tenantUUID,
		IsActive: isActive,
		Tags:     parseQueryArray(r.URL.Query().Get("tags")),
		Search:   r.URL.Query().Get("search"),
		Page:     paging.Page,
		PerPage:  paging.PerPage,
	}

	result, err := h.service.ListWorkflows(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	items := make([]*WorkflowResponse, len(result.Data))
	for i, wf := range result.Data {
		items[i] = toWorkflowResponse(wf)
	}

	resp := map[string]interface{}{
		"items":       items,
		"total":       result.Total,
		"page":        result.Page,
		"per_page":    result.PerPage,
		"total_pages": result.TotalPages,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// UpdateWorkflowRequest represents the request body for updating a workflow.
type UpdateWorkflowRequest struct {
	Name        *string  `json:"name" validate:"omitempty,min=1,max=255"`
	Description *string  `json:"description" validate:"omitempty,max=1000"`
	Tags        []string `json:"tags" validate:"max=10,dive,max=50"`
	IsActive    *bool    `json:"is_active"`
	// MaxChangesPerRun sets the draft's change cap (0: 250; at most 1,000).
	MaxChangesPerRun *int `json:"max_changes_per_run" validate:"omitempty,min=0,max=1000"`
}

// UpdateWorkflow handles PUT /api/v1/workflows/{id}
func (h *WorkflowHandler) UpdateWorkflow(w http.ResponseWriter, r *http.Request) {
	workflowID := chi.URLParam(r, "id")
	tenantID := middleware.GetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req UpdateWorkflowRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	workflowUUID, err := shared.IDFromString(workflowID)
	if err != nil {
		apierror.BadRequest("Invalid workflow ID").WriteJSON(w)
		return
	}

	userUUID, _ := shared.IDFromString(userID)

	// Switching an automation on or off is a publisher's decision
	// (automations:publish); switching it on makes its steps run as the
	// caller, who becomes its owner, so it needs every step's permission too.
	if req.IsActive != nil && !middleware.HasPermission(r.Context(), string(permission.AutomationsPublish)) {
		apierror.Forbidden("switching an automation on or off needs '" + string(permission.AutomationsPublish) + "'").WriteJSON(w)
		return
	}
	if req.IsActive != nil && *req.IsActive && !h.requireWorkflowPermissions(w, r, tenantUUID, workflowUUID) {
		return
	}

	input := automationsvc.UpdateWorkflowInput{
		TenantID:    tenantUUID,
		UserID:      userUUID,
		WorkflowID:  workflowUUID,
		Name:        req.Name,
		Description: req.Description,
		Tags:        req.Tags,
		IsActive:    req.IsActive,

		MaxChangesPerRun: req.MaxChangesPerRun,
	}

	wf, err := h.service.UpdateWorkflow(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(toWorkflowResponse(wf))
}

// DeleteWorkflow handles DELETE /api/v1/workflows/{id}
func (h *WorkflowHandler) DeleteWorkflow(w http.ResponseWriter, r *http.Request) {
	workflowID := chi.URLParam(r, "id")
	tenantID := middleware.GetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	workflowUUID, err := shared.IDFromString(workflowID)
	if err != nil {
		apierror.BadRequest("Invalid workflow ID").WriteJSON(w)
		return
	}

	userUUID, _ := shared.IDFromString(userID)

	if err := h.service.DeleteWorkflow(r.Context(), tenantUUID, userUUID, workflowUUID); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// UpdateWorkflowGraphRequest represents the request body for updating a workflow's graph.
type UpdateWorkflowGraphRequest struct {
	Name        *string             `json:"name" validate:"omitempty,min=1,max=255"`
	Description *string             `json:"description" validate:"omitempty,max=1000"`
	Tags        []string            `json:"tags" validate:"max=10,dive,max=50"`
	Nodes       []NodeRequest       `json:"nodes" validate:"min=1,max=50,dive"`
	Edges       []CreateEdgeRequest `json:"edges" validate:"max=100,dive"`
}

// UpdateWorkflowGraph handles PUT /api/v1/workflows/{id}/graph
// This endpoint atomically replaces the entire workflow graph (nodes and edges).
func (h *WorkflowHandler) UpdateWorkflowGraph(w http.ResponseWriter, r *http.Request) {
	workflowID := chi.URLParam(r, "id")
	tenantID := middleware.GetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req UpdateWorkflowGraphRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	workflowUUID, err := shared.IDFromString(workflowID)
	if err != nil {
		apierror.BadRequest("Invalid workflow ID").WriteJSON(w)
		return
	}

	userUUID, _ := shared.IDFromString(userID)

	// AuthZ: action nodes are gated by the permission of their underlying
	// mutation, mirroring the direct API routes (see workflow_action_authz.go).
	actionCfgs := make([]*NodeConfigRequest, len(req.Nodes))
	for i := range req.Nodes {
		actionCfgs[i] = req.Nodes[i].Config
	}
	if !h.requireActionPermissions(w, r, actionCfgs...) {
		return
	}

	// Convert nodes
	nodes := make([]automationsvc.CreateNodeInput, len(req.Nodes))
	for i, n := range req.Nodes {
		nodes[i] = automationsvc.CreateNodeInput{
			NodeKey:     n.NodeKey,
			NodeType:    automation.NodeType(n.NodeType),
			Name:        n.Name,
			Description: n.Description,
		}
		if n.UIPosition != nil {
			nodes[i].UIPositionX = n.UIPosition.X
			nodes[i].UIPositionY = n.UIPosition.Y
		}
		if n.Config != nil {
			nodes[i].Config = toNodeConfig(n.Config)
		}
	}

	// Convert edges
	edges := make([]automationsvc.CreateEdgeInput, len(req.Edges))
	for i, e := range req.Edges {
		edges[i] = automationsvc.CreateEdgeInput{
			SourceNodeKey: e.SourceNodeKey,
			TargetNodeKey: e.TargetNodeKey,
			SourceHandle:  e.SourceHandle,
			Label:         e.Label,
		}
	}

	input := automationsvc.UpdateWorkflowGraphInput{
		TenantID:    tenantUUID,
		UserID:      userUUID,
		WorkflowID:  workflowUUID,
		Name:        req.Name,
		Description: req.Description,
		Tags:        req.Tags,
		Nodes:       nodes,
		Edges:       edges,
	}

	wf, err := h.service.UpdateWorkflowGraph(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(toWorkflowResponse(wf))
}

// --- Node Handlers ---

// AddNode handles POST /api/v1/workflows/{id}/nodes
func (h *WorkflowHandler) AddNode(w http.ResponseWriter, r *http.Request) {
	workflowID := chi.URLParam(r, "id")
	tenantID := middleware.GetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req NodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	workflowUUID, err := shared.IDFromString(workflowID)
	if err != nil {
		apierror.BadRequest("Invalid workflow ID").WriteJSON(w)
		return
	}

	userUUID, _ := shared.IDFromString(userID)

	// AuthZ: the new node and every step already in the workflow.
	if !h.requireWorkflowPermissions(w, r, tenantUUID, workflowUUID, req.Config) {
		return
	}

	input := automationsvc.AddNodeInput{
		TenantID:    tenantUUID,
		UserID:      userUUID,
		WorkflowID:  workflowUUID,
		NodeKey:     req.NodeKey,
		NodeType:    automation.NodeType(req.NodeType),
		Name:        req.Name,
		Description: req.Description,
	}
	if req.UIPosition != nil {
		input.UIPositionX = req.UIPosition.X
		input.UIPositionY = req.UIPosition.Y
	}
	if req.Config != nil {
		input.Config = toNodeConfig(req.Config)
	}

	node, err := h.service.AddNode(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(toNodeResponse(node))
}

// UpdateNodeRequest represents the request body for updating a node.
type UpdateNodeRequest struct {
	Name        *string                    `json:"name" validate:"omitempty,min=1,max=255"`
	Description *string                    `json:"description" validate:"omitempty,max=1000"`
	UIPosition  *WorkflowUIPositionRequest `json:"ui_position"`
	Config      *NodeConfigRequest         `json:"config"`
}

// UpdateNode handles PUT /api/v1/workflows/{id}/nodes/{nodeId}
func (h *WorkflowHandler) UpdateNode(w http.ResponseWriter, r *http.Request) {
	workflowID := chi.URLParam(r, "id")
	nodeID := chi.URLParam(r, "nodeId")
	tenantID := middleware.GetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req UpdateNodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	workflowUUID, err := shared.IDFromString(workflowID)
	if err != nil {
		apierror.BadRequest("Invalid workflow ID").WriteJSON(w)
		return
	}

	nodeUUID, err := shared.IDFromString(nodeID)
	if err != nil {
		apierror.BadRequest("Invalid node ID").WriteJSON(w)
		return
	}

	userUUID, _ := shared.IDFromString(userID)

	// AuthZ: a config edit needs the edited config's permission and that of
	// every step already in the workflow (a trigger or condition edit
	// changes what those steps run on). A name or position edit changes
	// nothing that runs.
	if req.Config != nil && !h.requireWorkflowPermissions(w, r, tenantUUID, workflowUUID, req.Config) {
		return
	}

	input := automationsvc.UpdateNodeInput{
		TenantID:    tenantUUID,
		UserID:      userUUID,
		WorkflowID:  workflowUUID,
		NodeID:      nodeUUID,
		Name:        req.Name,
		Description: req.Description,
	}
	if req.UIPosition != nil {
		input.UIPositionX = &req.UIPosition.X
		input.UIPositionY = &req.UIPosition.Y
	}
	if req.Config != nil {
		cfg := toNodeConfig(req.Config)
		input.Config = &cfg
	}

	node, err := h.service.UpdateNode(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(toNodeResponse(node))
}

// DeleteNode handles DELETE /api/v1/workflows/{id}/nodes/{nodeId}
func (h *WorkflowHandler) DeleteNode(w http.ResponseWriter, r *http.Request) {
	workflowID := chi.URLParam(r, "id")
	nodeID := chi.URLParam(r, "nodeId")
	tenantID := middleware.GetTenantID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	workflowUUID, err := shared.IDFromString(workflowID)
	if err != nil {
		apierror.BadRequest("Invalid workflow ID").WriteJSON(w)
		return
	}

	nodeUUID, err := shared.IDFromString(nodeID)
	if err != nil {
		apierror.BadRequest("Invalid node ID").WriteJSON(w)
		return
	}

	// AuthZ: deleting a node (a condition in front of an action) changes
	// what the remaining steps run on.
	if !h.requireWorkflowPermissions(w, r, tenantUUID, workflowUUID) {
		return
	}

	userUUID, _ := shared.IDFromString(middleware.GetUserID(r.Context()))
	if err := h.service.DeleteNode(r.Context(), tenantUUID, userUUID, workflowUUID, nodeUUID); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// --- Edge Handlers ---

// AddEdge handles POST /api/v1/workflows/{id}/edges
func (h *WorkflowHandler) AddEdge(w http.ResponseWriter, r *http.Request) {
	workflowID := chi.URLParam(r, "id")
	tenantID := middleware.GetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req CreateEdgeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	workflowUUID, err := shared.IDFromString(workflowID)
	if err != nil {
		apierror.BadRequest("Invalid workflow ID").WriteJSON(w)
		return
	}

	userUUID, _ := shared.IDFromString(userID)

	// AuthZ: rewiring changes what the steps run on, so it needs the
	// permission of every step, like editing a node.
	if !h.requireWorkflowPermissions(w, r, tenantUUID, workflowUUID) {
		return
	}

	input := automationsvc.AddEdgeInput{
		TenantID:      tenantUUID,
		UserID:        userUUID,
		WorkflowID:    workflowUUID,
		SourceNodeKey: req.SourceNodeKey,
		TargetNodeKey: req.TargetNodeKey,
		SourceHandle:  req.SourceHandle,
		Label:         req.Label,
	}

	edge, err := h.service.AddEdge(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(toEdgeResponse(edge))
}

// DeleteEdge handles DELETE /api/v1/workflows/{id}/edges/{edgeId}
func (h *WorkflowHandler) DeleteEdge(w http.ResponseWriter, r *http.Request) {
	workflowID := chi.URLParam(r, "id")
	edgeID := chi.URLParam(r, "edgeId")
	tenantID := middleware.GetTenantID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	workflowUUID, err := shared.IDFromString(workflowID)
	if err != nil {
		apierror.BadRequest("Invalid workflow ID").WriteJSON(w)
		return
	}

	edgeUUID, err := shared.IDFromString(edgeID)
	if err != nil {
		apierror.BadRequest("Invalid edge ID").WriteJSON(w)
		return
	}

	// AuthZ: removing an edge (the one through a condition) changes what
	// the steps run on.
	if !h.requireWorkflowPermissions(w, r, tenantUUID, workflowUUID) {
		return
	}

	userUUID, _ := shared.IDFromString(middleware.GetUserID(r.Context()))
	if err := h.service.DeleteEdge(r.Context(), tenantUUID, userUUID, workflowUUID, edgeUUID); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// --- Run Handlers ---

// TriggerWorkflow handles POST /api/v1/workflows/{id}/runs
func (h *WorkflowHandler) TriggerWorkflow(w http.ResponseWriter, r *http.Request) {
	workflowID := chi.URLParam(r, "id")
	tenantID := middleware.GetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req TriggerWorkflowRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	workflowUUID, err := shared.IDFromString(workflowID)
	if err != nil {
		apierror.BadRequest("Invalid workflow ID").WriteJSON(w)
		return
	}

	if len(req.TriggerData) > 0 {
		apierror.BadRequest("trigger_data is not accepted; name the subject with finding_id or asset_id").WriteJSON(w)
		return
	}

	userUUID, err := shared.IDFromString(userID)
	if err != nil {
		apierror.Forbidden("a manual run acts as the person who starts it").WriteJSON(w)
		return
	}

	input := automationsvc.ManualRunInput{
		TenantID:   tenantUUID,
		UserID:     userUUID,
		WorkflowID: workflowUUID,
	}
	if req.FindingID != "" {
		id, err := shared.IDFromString(req.FindingID)
		if err != nil {
			apierror.BadRequest("Invalid finding ID").WriteJSON(w)
			return
		}
		input.FindingID = &id
	}
	if req.AssetID != "" {
		id, err := shared.IDFromString(req.AssetID)
		if err != nil {
			apierror.BadRequest("Invalid asset ID").WriteJSON(w)
			return
		}
		input.AssetID = &id
	}

	run, err := h.service.TriggerManualRun(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(toWorkflowRunResponse(run))
}

// GetRun handles GET /api/v1/workflow-runs/{id}
func (h *WorkflowHandler) GetRun(w http.ResponseWriter, r *http.Request) {
	runID := chi.URLParam(r, "id")
	tenantID := middleware.GetTenantID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	runUUID, err := shared.IDFromString(runID)
	if err != nil {
		apierror.BadRequest("Invalid run ID").WriteJSON(w)
		return
	}

	userUUID, _ := shared.IDFromString(middleware.GetUserID(r.Context()))
	d, err := h.service.GetRunForCaller(r.Context(), tenantUUID, userUUID, runUUID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	writeRunDetail(w, d)
}

// writeRunDetail writes a run read through GetRunForCaller (already redacted
// for the caller's scope).
func writeRunDetail(w http.ResponseWriter, d *automationsvc.RunDetail) {
	resp := toWorkflowRunResponse(d.Run)
	until := d.RetainedUntil.Format("2006-01-02T15:04:05Z07:00")
	resp.RetainedUntil = &until
	for _, dl := range d.Deliveries {
		resp.Deliveries = append(resp.Deliveries, WorkflowDeliveryResponse{
			ID: dl.ID.String(), NodeKey: dl.NodeKey, Channel: dl.Channel, Target: dl.Target, Mode: string(dl.Mode),
			Status: string(dl.Status), Attempts: dl.Attempts, Payload: dl.Payload, ExternalRef: dl.ExternalRef,
			Error: dl.Error, CreatedAt: dl.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// ListRuns handles GET /api/v1/workflow-runs
func (h *WorkflowHandler) ListRuns(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTenantID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	paging, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	input := automationsvc.ListWorkflowRunsInput{
		TenantID: tenantUUID,
		Page:     paging.Page,
		PerPage:  paging.PerPage,
	}

	if wfID := r.URL.Query().Get("workflow_id"); wfID != "" {
		wfUUID, err := shared.IDFromString(wfID)
		if err == nil {
			input.WorkflowID = &wfUUID
		}
	}

	if status := r.URL.Query().Get("status"); status != "" {
		s := automation.RunStatus(status)
		input.Status = &s
	}
	if mode := automation.Mode(r.URL.Query().Get("mode")); mode.IsValid() {
		input.Mode = &mode
	}

	userUUID, _ := shared.IDFromString(middleware.GetUserID(r.Context()))
	result, err := h.service.ListRunsForCaller(r.Context(), userUUID, input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	items := make([]*WorkflowRunResponse, len(result.Data))
	for i, run := range result.Data {
		items[i] = toWorkflowRunResponse(run)
	}

	resp := map[string]interface{}{
		"items":       items,
		"total":       result.Total,
		"page":        result.Page,
		"per_page":    result.PerPage,
		"total_pages": result.TotalPages,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// CancelRun handles POST /api/v1/workflow-runs/{id}/cancel
func (h *WorkflowHandler) CancelRun(w http.ResponseWriter, r *http.Request) {
	runID := chi.URLParam(r, "id")
	tenantID := middleware.GetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	runUUID, err := shared.IDFromString(runID)
	if err != nil {
		apierror.BadRequest("Invalid run ID").WriteJSON(w)
		return
	}

	userUUID, _ := shared.IDFromString(userID)

	if err := h.service.CancelRun(r.Context(), tenantUUID, userUUID, runUUID); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// ResumeRun handles POST /api/v1/workflow-runs/{id}/approve.
// @Summary      Let a paused automation run continue
// @Description  A live run that reached its change cap (status paused, pause_reason blast_radius) continues past the cap; its finished steps are kept. Only a paused run resumes.
// @Tags         Automations
// @Produce      json
// @Param        id   path  string  true  "Run ID"
// @Success      200  {object}  WorkflowRunResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /workflow-runs/{id}/approve [post]
func (h *WorkflowHandler) ResumeRun(w http.ResponseWriter, r *http.Request) {
	tenantUUID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}
	runUUID, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.BadRequest("Invalid run ID").WriteJSON(w)
		return
	}
	userUUID, _ := shared.IDFromString(middleware.GetUserID(r.Context()))
	// A run about a subject outside the caller's scope is not theirs to
	// continue (404, like one that does not exist).
	if _, err := h.service.GetRunForCaller(r.Context(), tenantUUID, userUUID, runUUID); err != nil {
		h.handleServiceError(w, err)
		return
	}
	if err := h.service.ResumeRun(r.Context(), tenantUUID, userUUID, runUUID); err != nil {
		h.handleServiceError(w, err)
		return
	}
	// The run comes back through the same scope-redacted read as GET, never
	// the raw row.
	d, err := h.service.GetRunForCaller(r.Context(), tenantUUID, userUUID, runUUID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	writeRunDetail(w, d)
}

// --- Conversion Helpers ---

func toNodeConfig(req *NodeConfigRequest) automation.NodeConfig {
	if req == nil {
		return automation.NodeConfig{}
	}
	return automation.NodeConfig{
		TriggerType:        automation.TriggerType(req.TriggerType),
		TriggerConfig:      req.TriggerConfig,
		ConditionExpr:      req.ConditionExpr,
		ActionType:         automation.ActionType(req.ActionType),
		ActionConfig:       req.ActionConfig,
		NotificationType:   automation.NotificationType(req.NotificationType),
		NotificationConfig: req.NotificationConfig,
	}
}

func toWorkflowResponse(wf *automation.Workflow) *WorkflowResponse {
	resp := &WorkflowResponse{
		ID:             wf.ID.String(),
		TenantID:       wf.TenantID.String(),
		Name:           wf.Name,
		Description:    wf.Description,
		IsActive:       wf.IsActive,
		DisabledReason: wf.DisabledReason,
		Mode:           string(wf.Mode),

		MaxChangesPerRun: automation.EffectiveMaxChanges(wf.MaxChangesPerRun),
		Tags:             wf.Tags,
		TotalRuns:        wf.TotalRuns,
		SuccessfulRuns:   wf.SuccessfulRuns,
		FailedRuns:       wf.FailedRuns,
		LastRunStatus:    wf.LastRunStatus,
		CreatedAt:        wf.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
		UpdatedAt:        wf.UpdatedAt.Format("2006-01-02T15:04:05Z07:00"),
	}

	if wf.LastRunID != nil {
		id := wf.LastRunID.String()
		resp.LastRunID = &id
	}

	if wf.LastRunAt != nil {
		ts := wf.LastRunAt.Format("2006-01-02T15:04:05Z07:00")
		resp.LastRunAt = &ts
	}

	if wf.CreatedBy != nil {
		id := wf.CreatedBy.String()
		resp.CreatedBy = &id
	}

	resp.UnsupportedFeatures = wf.UnsupportedFeatures()

	if wf.Summary != nil {
		sum := &WorkflowSummaryResponse{
			TriggerType: wf.Summary.TriggerType,
			StepCount:   len(wf.Summary.Steps),
			Steps:       make([]WorkflowStepResponse, len(wf.Summary.Steps)),
		}
		for i, st := range wf.Summary.Steps {
			sum.Steps[i] = WorkflowStepResponse{NodeType: st.NodeType, Kind: st.Kind}
		}
		resp.Summary = sum
		resp.DraftChanged = wf.Summary.DraftChanged
	}

	if len(wf.Nodes) > 0 {
		resp.Nodes = make([]NodeResponse, len(wf.Nodes))
		for i, n := range wf.Nodes {
			resp.Nodes[i] = *toNodeResponse(n)
		}
	}

	if len(wf.Edges) > 0 {
		resp.Edges = make([]EdgeResponse, len(wf.Edges))
		for i, e := range wf.Edges {
			resp.Edges[i] = *toEdgeResponse(e)
		}
	}

	return resp
}

func toNodeResponse(n *automation.Node) *NodeResponse {
	return &NodeResponse{
		ID:          n.ID.String(),
		WorkflowID:  n.WorkflowID.String(),
		NodeKey:     n.NodeKey,
		NodeType:    string(n.NodeType),
		Name:        n.Name,
		Description: n.Description,
		UIPosition: WorkflowUIPositionResponse{
			X: n.UIPosition.X,
			Y: n.UIPosition.Y,
		},
		Config: NodeConfigResponse{
			TriggerType:        string(n.Config.TriggerType),
			TriggerConfig:      n.Config.TriggerConfig,
			ConditionExpr:      n.Config.ConditionExpr,
			ActionType:         string(n.Config.ActionType),
			ActionConfig:       n.Config.ActionConfig,
			NotificationType:   string(n.Config.NotificationType),
			NotificationConfig: n.Config.NotificationConfig,
		},
		CreatedAt: n.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
	}
}

func toEdgeResponse(e *automation.Edge) *EdgeResponse {
	return &EdgeResponse{
		ID:            e.ID.String(),
		WorkflowID:    e.WorkflowID.String(),
		SourceNodeKey: e.SourceNodeKey,
		TargetNodeKey: e.TargetNodeKey,
		SourceHandle:  e.SourceHandle,
		Label:         e.Label,
		CreatedAt:     e.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
	}
}

func toWorkflowRunResponse(run *automation.Run) *WorkflowRunResponse {
	resp := &WorkflowRunResponse{
		ID:             run.ID.String(),
		WorkflowID:     run.WorkflowID.String(),
		TenantID:       run.TenantID.String(),
		TriggerType:    string(run.TriggerType),
		TriggerData:    run.TriggerData,
		Status:         string(run.Status),
		Mode:           string(run.Mode),
		VersionID:      idPtrString(run.VersionID),
		PauseReason:    run.PauseReason,
		TotalNodes:     run.TotalNodes,
		CompletedNodes: run.CompletedNodes,
		FailedNodes:    run.FailedNodes,
		ErrorMessage:   run.ErrorMessage,
		CreatedAt:      run.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
	}

	if run.TriggeredBy != nil {
		id := run.TriggeredBy.String()
		resp.TriggeredBy = &id
	}

	if run.StartedAt != nil {
		ts := run.StartedAt.Format("2006-01-02T15:04:05Z07:00")
		resp.StartedAt = &ts
	}

	if run.CompletedAt != nil {
		ts := run.CompletedAt.Format("2006-01-02T15:04:05Z07:00")
		resp.CompletedAt = &ts
	}

	if len(run.NodeRuns) > 0 {
		resp.NodeRuns = make([]NodeRunResponse, len(run.NodeRuns))
		for i, nr := range run.NodeRuns {
			resp.NodeRuns[i] = toNodeRunResponse(nr)
		}
	}

	return resp
}

func toNodeRunResponse(nr *automation.NodeRun) NodeRunResponse {
	resp := NodeRunResponse{
		ID:            nr.ID.String(),
		WorkflowRunID: nr.WorkflowRunID.String(),
		NodeID:        nr.NodeID.String(),
		NodeKey:       nr.NodeKey,
		NodeType:      string(nr.NodeType),
		Status:        string(nr.Status),
		Input:         nr.Input,
		Output:        nr.Output,
		ErrorMessage:  nr.ErrorMessage,
		ErrorCode:     nr.ErrorCode,
		InCount:       nr.InCount,
		OutCount:      nr.OutCount,
		Skipped:       nr.Skipped,
	}

	if nr.StartedAt != nil {
		ts := nr.StartedAt.Format("2006-01-02T15:04:05Z07:00")
		resp.StartedAt = &ts
	}

	if nr.CompletedAt != nil {
		ts := nr.CompletedAt.Format("2006-01-02T15:04:05Z07:00")
		resp.CompletedAt = &ts
	}

	return resp
}

// handleValidationError converts validation errors to API errors.
func (h *WorkflowHandler) handleValidationError(w http.ResponseWriter, err error) {
	var validationErrors validator.ValidationErrors
	if errors.As(err, &validationErrors) {
		apiErrors := make([]apierror.ValidationError, len(validationErrors))
		for i, ve := range validationErrors {
			apiErrors[i] = apierror.ValidationError{
				Field:   ve.Field,
				Message: ve.Message,
			}
		}
		apierror.ValidationFailed("Validation failed", apiErrors).WriteJSON(w)
		return
	}
	apierror.BadRequest("Validation error").WriteJSON(w)
}

// handleServiceError converts service errors to API errors.
func (h *WorkflowHandler) handleServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, shared.ErrNotFound):
		var de *shared.DomainError
		if errors.As(err, &de) && de.Code == automationsvc.ErrCodeRunNotAuthorized {
			// A run subject outside the caller's data scope: the same
			// answer as one that does not exist.
			apierror.New(http.StatusNotFound, apierror.Code(de.Code), de.Message).WriteJSON(w)
			return
		}
		apierror.NotFound("Workflow").WriteJSON(w)
	case errors.Is(err, shared.ErrAlreadyExists):
		apierror.Conflict("Workflow already exists").WriteJSON(w)
	case errors.Is(err, shared.ErrConflict):
		var de *shared.DomainError
		if errors.As(err, &de) && de.Code != "" {
			apierror.New(http.StatusConflict, apierror.Code(de.Code), de.Message).WriteJSON(w)
			return
		}
		apierror.Conflict(err.Error()).WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		// A domain error carries a stable code (WORKFLOW_GRAPH_CYCLE,
		// UNSUPPORTED_WORKFLOW_FEATURE, ...) the client can act on.
		var de *shared.DomainError
		if errors.As(err, &de) && de.Code != "" && de.Code != "VALIDATION" {
			apierror.New(http.StatusBadRequest, apierror.Code(de.Code), de.Message).WriteJSON(w)
			return
		}
		apierror.BadRequest(err.Error()).WriteJSON(w)
	case errors.Is(err, shared.ErrUnauthorized):
		apierror.Unauthorized("").WriteJSON(w)
	case errors.Is(err, shared.ErrForbidden):
		var de *shared.DomainError
		if errors.As(err, &de) && de.Code == automationsvc.ErrCodeRunNotAuthorized {
			apierror.Forbidden(de.Message).WriteJSON(w)
			return
		}
		if errors.As(err, &de) && de.Code != "" {
			apierror.New(http.StatusForbidden, apierror.Code(de.Code), de.Message).WriteJSON(w)
			return
		}
		apierror.Forbidden("").WriteJSON(w)
	default:
		apierror.WriteServiceError(w, h.logger, err, "")
	}
}
