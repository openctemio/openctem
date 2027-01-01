package handler

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/asset"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/relationship"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// RelationshipSuggestionHandler handles relationship suggestion HTTP requests.
type RelationshipSuggestionHandler struct {
	configAuditor
	service        *asset.RelationshipSuggestionService
	logger         *logger.Logger
	generateMu     sync.Mutex
	lastGenerateAt map[string]time.Time // tenant_id -> last generate time
}

// NewRelationshipSuggestionHandler creates a new RelationshipSuggestionHandler.
func NewRelationshipSuggestionHandler(svc *asset.RelationshipSuggestionService, log *logger.Logger) *RelationshipSuggestionHandler {
	return &RelationshipSuggestionHandler{
		service:        svc,
		logger:         log,
		lastGenerateAt: make(map[string]time.Time),
	}
}

// =============================================================================
// Response types
// =============================================================================

// SuggestionResponse represents a suggestion in API responses.
type SuggestionResponse struct {
	ID               string     `json:"id"`
	SourceAssetID    string     `json:"source_asset_id"`
	SourceAssetName  string     `json:"source_asset_name"`
	SourceAssetType  string     `json:"source_asset_type"`
	TargetAssetID    string     `json:"target_asset_id"`
	TargetAssetName  string     `json:"target_asset_name"`
	TargetAssetType  string     `json:"target_asset_type"`
	RelationshipType string     `json:"relationship_type"`
	Reason           string     `json:"reason"`
	Confidence       float64    `json:"confidence"`
	Status           string     `json:"status"`
	ReviewedBy       *string    `json:"reviewed_by,omitempty"`
	ReviewedAt       *time.Time `json:"reviewed_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// ApproveAllResponse is the result of approving every pending suggestion.
type ApproveAllResponse struct {
	Status      string                     `json:"status"`
	Count       int                        `json:"count"`
	FailedCount int                        `json:"failed_count"`
	Failed      []FailedSuggestionResponse `json:"failed"`
}

// FailedSuggestionResponse is a suggestion that stayed pending.
type FailedSuggestionResponse struct {
	ID               string `json:"id"`
	SourceAssetName  string `json:"source_asset_name"`
	TargetAssetName  string `json:"target_asset_name"`
	RelationshipType string `json:"relationship_type"`
	Error            string `json:"error"`
}

// =============================================================================
// Handlers
// =============================================================================

// List handles GET /api/v1/relationships/suggestions
func (h *RelationshipSuggestionHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	query := r.URL.Query()
	page, ok := listPage(w, r, 20)
	if !ok {
		return
	}

	search := query.Get("search")
	result, err := h.service.ListPending(r.Context(), tenantID, search, page)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	data := make([]SuggestionResponse, 0, len(result.Data))
	for _, s := range result.Data {
		data = append(data, toSuggestionResponse(s))
	}

	response := ListResponse[SuggestionResponse]{
		Data:       data,
		Total:      result.Total,
		Page:       result.Page,
		PerPage:    result.PerPage,
		TotalPages: result.TotalPages,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

// Approve handles POST /api/v1/relationships/suggestions/{id}/approve
func (h *RelationshipSuggestionHandler) Approve(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	suggestionID := chi.URLParam(r, "id")
	reviewerID := middleware.GetUserID(r.Context())

	if reviewerID == "" {
		apierror.Unauthorized("user ID required").WriteJSON(w)
		return
	}

	if err := h.service.Approve(r.Context(), tenantID, suggestionID, reviewerID); err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.recordApproved(r, suggestionID, 1)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "approved"})
}

// recordApproved records an approval of relationship suggestions that
// succeeded: one entry per request, naming the suggestion for a single
// approval and carrying how many relationships were created. A bulk approval
// that created nothing leaves no entry.
func (h *RelationshipSuggestionHandler) recordApproved(r *http.Request, suggestionID string, count int) {
	if count <= 0 {
		return
	}
	event := auditapp.NewSuccessEvent(auditdom.ActionAssetRelationshipApproved, auditdom.ResourceTypeAssetRelationship, suggestionID).
		WithSeverity(auditdom.SeverityForAction(auditdom.ActionAssetRelationshipApproved)).
		WithMetadata("approved_count", count).
		WithMessage("Relationship suggestions approved")
	recordConfigAudit(r.Context(), h.audit, h.logger, configAuditContext(r), event)
}

// record records a decision on suggestions that succeeded.
func (h *RelationshipSuggestionHandler) record(r *http.Request, action auditdom.Action, suggestionID, message string, meta map[string]any) {
	event := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeAssetRelationship, suggestionID).
		WithSeverity(auditdom.SeverityForAction(action)).
		WithMessage(message)
	for k, v := range meta {
		event = event.WithMetadata(k, v)
	}
	recordConfigAudit(r.Context(), h.audit, h.logger, configAuditContext(r), event)
}

// Dismiss handles POST /api/v1/relationships/suggestions/{id}/dismiss
func (h *RelationshipSuggestionHandler) Dismiss(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	suggestionID := chi.URLParam(r, "id")
	reviewerID := middleware.GetUserID(r.Context())

	if reviewerID == "" {
		apierror.Unauthorized("user ID required").WriteJSON(w)
		return
	}

	if err := h.service.Dismiss(r.Context(), tenantID, suggestionID, reviewerID); err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.record(r, auditdom.ActionAssetRelationshipSuggestionDismissed, suggestionID,
		"Relationship suggestion dismissed", nil)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "dismissed"})
}

// ApproveAll handles POST /api/v1/relationships/suggestions/approve-all
func (h *RelationshipSuggestionHandler) ApproveAll(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	reviewerID := middleware.GetUserID(r.Context())

	if reviewerID == "" {
		apierror.Unauthorized("user ID required").WriteJSON(w)
		return
	}

	result, err := h.service.ApproveAll(r.Context(), tenantID, reviewerID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.recordApproved(r, "", result.Approved)

	failed := make([]FailedSuggestionResponse, 0, len(result.Failed))
	for _, f := range result.Failed {
		failed = append(failed, FailedSuggestionResponse(f))
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(ApproveAllResponse{
		Status: "approved", Count: result.Approved, FailedCount: result.FailedCount, Failed: failed,
	})
}

// ApproveBatch handles POST /api/v1/relationships/suggestions/approve-batch
func (h *RelationshipSuggestionHandler) ApproveBatch(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	reviewerID := middleware.GetUserID(r.Context())

	if reviewerID == "" {
		apierror.Unauthorized("user ID required").WriteJSON(w)
		return
	}

	var req struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if !requestIDs(w, "ids", &req.IDs, maxBulkRequestIDs) {
		return
	}
	if len(req.IDs) == 0 {
		apierror.BadRequest("ids array is required").WriteJSON(w)
		return
	}

	count, err := h.service.ApproveBatch(r.Context(), tenantID, req.IDs, reviewerID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.recordApproved(r, "", count)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "approved", "count": count})
}

// UpdateType handles PATCH /api/v1/relationships/suggestions/{id}/type
func (h *RelationshipSuggestionHandler) UpdateType(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	suggestionID := chi.URLParam(r, "id")
	reviewerID := middleware.GetUserID(r.Context())

	if reviewerID == "" {
		apierror.Unauthorized("user ID required").WriteJSON(w)
		return
	}

	var req struct {
		RelationshipType string `json:"relationship_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}

	previous, err := h.service.UpdateRelationshipType(r.Context(), tenantID, suggestionID, req.RelationshipType, reviewerID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.record(r, auditdom.ActionAssetRelationshipSuggestionUpdated, suggestionID,
		"Relationship suggestion type changed",
		map[string]any{"previous_type": previous, "new_type": req.RelationshipType})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "updated"})
}

// Generate handles POST /api/v1/relationships/suggestions/generate
func (h *RelationshipSuggestionHandler) Generate(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	// Per-tenant cooldown: 1 generate per 30 seconds
	h.generateMu.Lock()
	if lastAt, ok := h.lastGenerateAt[tenantID]; ok && time.Since(lastAt) < 30*time.Second {
		h.generateMu.Unlock()
		apierror.TooManyRequests("Please wait before scanning again").WriteJSON(w)
		return
	}
	h.lastGenerateAt[tenantID] = time.Now()
	h.generateMu.Unlock()

	count, err := h.service.GenerateSuggestions(r.Context(), tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	h.record(r, auditdom.ActionAssetRelationshipSuggestionsGenerated, "",
		"Relationship suggestions generated", map[string]any{"created_count": count})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "generated", "count": count})
}

// CountPending handles GET /api/v1/relationships/suggestions/count
func (h *RelationshipSuggestionHandler) CountPending(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	count, err := h.service.CountPending(r.Context(), tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"count": count})
}

// =============================================================================
// Helpers
// =============================================================================

func toSuggestionResponse(s *relationship.Suggestion) SuggestionResponse {
	resp := SuggestionResponse{
		ID:               s.ID().String(),
		SourceAssetID:    s.SourceAssetID().String(),
		SourceAssetName:  s.SourceAssetName(),
		SourceAssetType:  s.SourceAssetType(),
		TargetAssetID:    s.TargetAssetID().String(),
		TargetAssetName:  s.TargetAssetName(),
		TargetAssetType:  s.TargetAssetType(),
		RelationshipType: s.RelationshipType(),
		Reason:           s.Reason(),
		Confidence:       s.Confidence(),
		Status:           s.Status(),
		ReviewedAt:       s.ReviewedAt(),
		CreatedAt:        s.CreatedAt(),
	}
	if s.ReviewedBy() != nil {
		reviewedByStr := s.ReviewedBy().String()
		resp.ReviewedBy = &reviewedByStr
	}
	return resp
}

func (h *RelationshipSuggestionHandler) handleServiceError(w http.ResponseWriter, err error) {
	apierror.WriteServiceError(w, h.logger, err, "Suggestion")
}
