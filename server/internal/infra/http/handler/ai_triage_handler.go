package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	aiaccessapp "github.com/openctemio/openctem/server/internal/app/aiaccess"
	ailimitapp "github.com/openctemio/openctem/server/internal/app/ailimit"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AITriageHandler handles AI triage HTTP requests.
// The handler can work with a nil triageService - in that case, it returns 503 Service Unavailable.
// This allows routes to be always registered while feature availability is controlled by:
// 1. Module middleware (checks is_active in database)
// 2. Service availability (checks if LLM provider is configured)
type AITriageHandler struct {
	triageService *aitriage.AITriageService // May be nil if AI triage is not configured
	access        *aiaccessapp.Service
	logger        *logger.Logger
	modules       moduleReader    // nil: every module is on
	works         *AICheckHandler // says which large work has a finding
}

// SetAccess wires who can use AI, so that the setup also says it of who asks.
func (h *AITriageHandler) SetAccess(s *aiaccessapp.Service) { h.access = s }

// ConfigOf is the AI setup of the organization with how far the person of the
// request may use it.
func (h *AITriageHandler) ConfigOf(ctx context.Context, tenantID shared.ID) (*aitriage.AIConfigInfo, error) {
	out, err := h.triageService.GetAIConfig(ctx, tenantID.String())
	if err != nil || h.access == nil {
		return out, err
	}
	l, err := h.access.LevelOf(ctx, tenantID, aiPerson(ctx))
	if err != nil {
		return nil, err
	}
	out.YourRole = aiRoleName(l)
	return out, nil
}

// SetWorks wires the large AI works.
func (h *AITriageHandler) SetWorks(w *AICheckHandler) { h.works = w }

// moduleReader is the route module gate (*middleware.ModuleGate).
type moduleReader interface {
	IsReadable(ctx context.Context, tenantID, moduleID string) bool
}

// SetModuleGate sets the gate that says whether a reader may open automations.
func (h *AITriageHandler) SetModuleGate(g moduleReader) { h.modules = g }

// NewAITriageHandler creates a new AI triage handler.
// triageService can be nil - handler will return 503 for operations that require the service.
func NewAITriageHandler(triageSvc *aitriage.AITriageService, log *logger.Logger) *AITriageHandler {
	return &AITriageHandler{
		triageService: triageSvc,
		logger:        log,
	}
}

// checkServiceAvailable returns true if the AI triage service is available.
// If not available, writes a 200 response with null data and returns false.
// This prevents noisy 503/404 errors when AI triage is simply not configured.
func (h *AITriageHandler) checkServiceAvailable(w http.ResponseWriter) bool {
	if h.triageService == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": nil, "ai_configured": false})
		return false
	}
	return true
}

// =============================================================================
// Request/Response Types
// =============================================================================

// RequestTriageRequest represents a request to trigger AI triage.
type RequestTriageRequest struct {
	Mode string `json:"mode"` // "quick" or "detailed" (optional, defaults to quick)
	// Again asks the model also when nothing changed since the last result.
	Again bool `json:"again"`
}

// RequestTriageResponse represents the response from triggering AI triage.
type RequestTriageResponse struct {
	JobID  string `json:"job_id"`
	Status string `json:"status"`
	// Joined: the analysis was there already; the caller waits for it too.
	Joined bool `json:"joined,omitempty"`
	// Waiting is its place in the queue.
	Waiting *aitriage.WaitingRun `json:"waiting,omitempty"`
	// Result is the last result: nothing changed since, so nothing was sent.
	Result *TriageResultResponse `json:"result,omitempty"`
	// WorkID is the large work that has the finding (status "with_ai"), for who
	// may open it.
	WorkID string `json:"work_id,omitempty"`
	// OnHold: that work stands still.
	OnHold bool `json:"on_hold,omitempty"`
}

// BulkTriageRequest represents a request to triage multiple findings.
type BulkTriageRequest struct {
	FindingIDs []string `json:"finding_ids"`
	Mode       string   `json:"mode"` // "quick" or "detailed" (optional)
	// Again asks the model also where nothing changed since the last result.
	Again bool `json:"again"`
}

// BulkTriageResponse represents the response from bulk triage.
type BulkTriageResponse struct {
	Jobs       []BulkTriageJob `json:"jobs"`
	TotalCount int             `json:"total_count"`
	Queued     int             `json:"queued"`
	Failed     int             `json:"failed"`
	// AlreadyWithAI were left out: a large work has them.
	AlreadyWithAI int `json:"already_with_ai"`
}

// BulkTriageJob represents a single job in bulk triage response.
type BulkTriageJob struct {
	FindingID string `json:"finding_id"`
	JobID     string `json:"job_id,omitempty"`
	Status    string `json:"status"`
	Error     string `json:"error,omitempty"`
}

// TriageResultResponse represents a triage result in API responses.
type TriageResultResponse struct {
	ID                      string  `json:"id"`
	Status                  string  `json:"status"`
	SeverityAssessment      string  `json:"severity_assessment,omitempty"`
	SeverityJustification   string  `json:"severity_justification,omitempty"`
	RiskScore               float64 `json:"risk_score,omitempty"`
	Exploitability          string  `json:"exploitability,omitempty"`
	ExploitabilityDetails   string  `json:"exploitability_details,omitempty"`
	BusinessImpact          string  `json:"business_impact,omitempty"`
	PriorityRank            int     `json:"priority_rank,omitempty"`
	FalsePositiveLikelihood float64 `json:"false_positive_likelihood,omitempty"`
	FalsePositiveReason     string  `json:"false_positive_reason,omitempty"`
	Summary                 string  `json:"summary,omitempty"`
	CreatedAt               string  `json:"created_at"`
	CompletedAt             string  `json:"completed_at,omitempty"`
	// ErrorCode is the failure code of a failed triage (internal_error,
	// ai_policy_restricted, provider_rate_limited, ...); the web UI
	// translates it. Raw internal error text is never returned.
	ErrorCode string `json:"error_code,omitempty"`
	// LLMModel is the model that was asked.
	LLMModel string `json:"llm_model,omitempty"`
	// NotFiled says why no request was filed from the result:
	// requester_rights, rights_not_checked, pentest, or what was turned off while
	// the model answered: ai_off, paused, switches_not_checked. The web UI translates it.
	NotFiled string `json:"not_filed,omitempty"`
	// SeverityNeedsPerson says why a proposed severity below the finding's own
	// waits for a person: known_exploited, internet_reachable.
	SeverityNeedsPerson []string `json:"severity_needs_person,omitempty"`
	// OlderInformation: the AI was asked before it got what the finding's page
	// shows. A new analysis uses it.
	OlderInformation bool `json:"older_information,omitempty"`
	// Answer is one of three, with its quotes; empty for an older result and
	// while the analysis runs. It is made by AI.
	Answer *aitriage.PressAnswer `json:"answer,omitempty"`
	// Waiting is where an analysis stands that has not ended (latest result only).
	Waiting *aitriage.WaitingRun `json:"waiting,omitempty"`
	// LastAnswer is the last completed result while this one, the latest, waits,
	// runs or failed (latest result only).
	LastAnswer *TriageResultResponse `json:"last_answer,omitempty"`
	// State is where the finding stands with the AI (latest result only). The
	// answer agrees with the finding or differs from it, or there is none yet.
	State string `json:"state,omitempty" enums:"waiting,on_hold,working,no_answer,differs_scanner,differs_person,waits_approval,looked,agrees,closed,cannot_tell,older"`
	// NeedsLook: the answer differs and nobody has looked or decided since.
	NeedsLook bool `json:"needs_look,omitempty"`
	// Look says who looked at the answer and left the finding as it is.
	Look *aitriage.LookView `json:"look,omitempty"`
	// GivenBy is the person whose AI this is; left out when nobody asked.
	GivenBy *aitriage.GiverView `json:"given_by,omitempty"`
	// Automatic: nobody asked, the analysis was started by itself.
	Automatic bool `json:"automatic,omitempty"`
	// Rule is the automation that asked. Left out when none did, when it is gone,
	// and for a reader who may not open automations.
	Rule *aitriage.RuleView `json:"rule,omitempty"`
	// Settings is what the question was asked with: left out without ai_triage:read
	// and for an answer from before it was kept.
	Settings *aitriagedom.Settings `json:"settings,omitempty"`
	// InWork is where a large AI work stands with the finding, as
	// GET /findings/{id}/ai-check answers it (latest result only; left out when no
	// work has the finding). Given also beside "data": null.
	InWork *AICheckAtIt `json:"in_work,omitempty"`
}

// =============================================================================
// Handlers
// =============================================================================

// RequestTriage handles POST /api/v1/findings/{id}/ai-triage
// Triggers AI triage for a finding.
func (h *AITriageHandler) RequestTriage(w http.ResponseWriter, r *http.Request) {
	if !h.checkServiceAvailable(w) {
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())
	// Use local user ID for activity recording (works with users table JOIN)
	localUserID := middleware.GetLocalUserID(r.Context())
	var userID string
	if !localUserID.IsZero() {
		userID = localUserID.String()
	}

	findingID := r.PathValue("id")
	if findingID == "" {
		apierror.BadRequest("Finding ID is required").WriteJSON(w)
		return
	}

	// Parse optional request body
	var req RequestTriageRequest
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			apierror.BadRequest("Invalid request body").WriteJSON(w)
			return
		}
	}

	// Validate mode field if provided
	if req.Mode != "" && req.Mode != "quick" && req.Mode != "detailed" {
		apierror.BadRequest("Invalid mode: must be 'quick' or 'detailed'").WriteJSON(w)
		return
	}

	h.logger.Info("AI triage requested",
		"tenant_id", logger.SanitizeValue(tenantID),
		"finding_id", logger.SanitizeValue(findingID),
		"user_id", logger.SanitizeValue(userID),
		"mode", logger.SanitizeValue(req.Mode),
	)

	// Request triage
	triageReq := aitriage.TriageRequest{
		TenantID:   tenantID,
		FindingID:  findingID,
		TriageType: "manual",
		UserID:     &userID,
		Again:      req.Again,
	}

	result, err := h.triageService.RequestTriage(r.Context(), triageReq)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	resp := RequestTriageResponse{JobID: result.JobID, Status: result.Status, Joined: result.Joined, Waiting: result.Waiting}
	switch {
	case result.Status == aitriage.StatusWithAI: // nothing was queued
		if h.works != nil {
			resp.WorkID = h.works.workOf(r, findingID)
			in := h.works.InWork(r, findingID)
			resp.OnHold = in != nil && in.State == string(aicheck.AtOnHold)
		}
		w.WriteHeader(http.StatusOK)
	case result.Result != nil: // nothing was queued
		last := h.toTriageResponse(r.Context(), result.Result)
		resp.Result = &last
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusAccepted)
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// GetTriageResult handles GET /api/v1/findings/{id}/ai-triage
// Gets the latest triage result for a finding.
func (h *AITriageHandler) GetTriageResult(w http.ResponseWriter, r *http.Request) {
	if !h.checkServiceAvailable(w) {
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())

	findingID := r.PathValue("id")
	if findingID == "" {
		apierror.BadRequest("Finding ID is required").WriteJSON(w)
		return
	}

	result, err := h.triageService.GetLatestTriageByFinding(r.Context(), tenantID, findingID, middleware.GetLocalUserID(r.Context()))
	if err != nil {
		// "Not found" means no triage has been run yet — return 200 with null data
		// instead of 404, since the finding exists but just hasn't been triaged.
		if errors.Is(err, shared.ErrNotFound) {
			none := map[string]interface{}{"data": nil}
			if in := h.works.InWork(r, findingID); in != nil {
				none["in_work"] = in
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(none)
			return
		}
		h.handleServiceError(w, err)
		return
	}

	resp := h.toTriageResponse(r.Context(), result)
	resp.InWork = h.works.InWork(r, findingID)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// GetTriageResultByID handles GET /api/v1/findings/{id}/ai-triage/{triage_id}
// Gets a specific triage result by ID.
func (h *AITriageHandler) GetTriageResultByID(w http.ResponseWriter, r *http.Request) {
	if !h.checkServiceAvailable(w) {
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())

	findingID := r.PathValue("id")
	triageID := r.PathValue("triageId")
	if findingID == "" || triageID == "" {
		apierror.BadRequest("Finding ID and Triage ID are required").WriteJSON(w)
		return
	}

	result, err := h.triageService.GetTriageResult(r.Context(), tenantID, triageID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(h.toTriageResponse(r.Context(), result))
}

// ListTriageHistory handles GET /api/v1/findings/{id}/ai-triage/history
// Gets the triage history for a finding.
func (h *AITriageHandler) ListTriageHistory(w http.ResponseWriter, r *http.Request) {
	if !h.checkServiceAvailable(w) {
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())

	findingID := r.PathValue("id")
	if findingID == "" {
		apierror.BadRequest("Finding ID is required").WriteJSON(w)
		return
	}

	paging, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	limit, offset := paging.Limit(), paging.Offset()

	results, total, err := h.triageService.ListTriageHistory(r.Context(), tenantID, findingID, limit, offset)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	data := make([]TriageResultResponse, len(results))
	for i, res := range results {
		data[i] = h.toTriageResponse(r.Context(), res)
	}

	response := struct {
		Data    []TriageResultResponse `json:"data"`
		Total   int                    `json:"total"`
		Page    int                    `json:"page"`
		PerPage int                    `json:"per_page"`
	}{
		Data:    data,
		Total:   total,
		Page:    paging.Page,
		PerPage: paging.PerPage,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}

// RequestBulkTriage handles POST /api/v1/findings/ai-triage, and the retired
// POST /api/v1/findings/ai-triage/bulk.
// @Summary      Ask AI triage for several findings
// @Description  Up to 100 findings the caller may see. All of them are accepted or none. The answer names each finding: queued, joined (an analysis of it waits or runs already), unchanged (the last result still holds; send again to ask the model anyway) or failed with a code (repeat_limit: asked again three times today while nothing has changed). Needs findings:write, findings:bulk_update and ai_triage:trigger.
// @Tags         Findings
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body  body  BulkTriageRequest  true  "The findings"
// @Success      202  {object}  BulkTriageResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error  "AI_QUEUE_FULL_PERSON or AI_QUEUE_FULL_ORG, with waiting and limit"
// @Router       /findings/ai-triage [post]
func (h *AITriageHandler) RequestBulkTriage(w http.ResponseWriter, r *http.Request) {
	if !h.checkServiceAvailable(w) {
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())
	// Use local user ID for activity recording (works with users table JOIN)
	localUserID := middleware.GetLocalUserID(r.Context())
	var userID string
	if !localUserID.IsZero() {
		userID = localUserID.String()
	}

	// SECURITY: Limit payload size to prevent DoS (64KB should be enough for 100 UUIDs)
	const maxBulkPayloadSize = 64 * 1024 // 64KB
	// One page of findings at the largest page size.
	const maxBulkTriageFindings = 100
	if r.ContentLength > maxBulkPayloadSize {
		apierror.BadRequest("Request payload too large. Maximum size is 64KB.").WriteJSON(w)
		return
	}

	// Use LimitReader as additional protection (ContentLength can be spoofed)
	limitedReader := http.MaxBytesReader(w, r.Body, maxBulkPayloadSize)
	var req BulkTriageRequest
	if err := json.NewDecoder(limitedReader).Decode(&req); err != nil {
		if err.Error() == "http: request body too large" {
			apierror.BadRequest("Request payload too large. Maximum size is 64KB.").WriteJSON(w)
			return
		}
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if len(req.FindingIDs) == 0 {
		apierror.BadRequest("At least one finding ID is required").WriteJSON(w)
		return
	}

	if !requestIDs(w, "finding_ids", &req.FindingIDs, maxBulkTriageFindings) {
		return
	}

	// Validate mode field if provided
	if req.Mode != "" && req.Mode != "quick" && req.Mode != "detailed" {
		apierror.BadRequest("Invalid mode: must be 'quick' or 'detailed'").WriteJSON(w)
		return
	}

	// Validate all finding IDs are valid UUIDs (prevents injection)
	for i, id := range req.FindingIDs {
		if len(id) != 36 { // UUID format: 8-4-4-4-12 = 36 chars
			apierror.BadRequest("Invalid finding ID format at index " + strconv.Itoa(i)).WriteJSON(w)
			return
		}
	}

	h.logger.Info("Bulk AI triage requested",
		"tenant_id", tenantID,
		"count", len(req.FindingIDs),
		"user_id", userID,
	)

	// Request bulk triage
	bulkReq := aitriage.BulkTriageRequest{
		TenantID:   tenantID,
		FindingIDs: req.FindingIDs,
		UserID:     &userID,
		Again:      req.Again,
	}

	result, err := h.triageService.RequestBulkTriage(r.Context(), bulkReq)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	// Convert to response
	resp := BulkTriageResponse{
		Jobs:       make([]BulkTriageJob, len(result.Jobs)),
		TotalCount: result.TotalCount,
		Queued:     result.Queued,
		Failed:     result.Failed,

		AlreadyWithAI: result.AlreadyWithAI,
	}
	for i, job := range result.Jobs {
		resp.Jobs[i] = BulkTriageJob{
			FindingID: job.FindingID,
			JobID:     job.JobID,
			Status:    job.Status,
			Error:     job.Error,
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(resp)
}

// =============================================================================
// Helpers
// =============================================================================

func (h *AITriageHandler) toTriageResponse(ctx context.Context, r *aitriage.TriageResultResponse) TriageResultResponse {
	resp := TriageResultResponse{
		ID:                      r.ID,
		Status:                  r.Status,
		SeverityAssessment:      r.SeverityAssessment,
		SeverityJustification:   r.SeverityJustification,
		RiskScore:               r.RiskScore,
		Exploitability:          r.Exploitability,
		ExploitabilityDetails:   r.ExploitabilityDetails,
		BusinessImpact:          r.BusinessImpact,
		PriorityRank:            r.PriorityRank,
		FalsePositiveLikelihood: r.FalsePositiveLikelihood,
		FalsePositiveReason:     r.FalsePositiveReason,
		Summary:                 r.Summary,
		CreatedAt:               r.CreatedAt.Format("2006-01-02T15:04:05Z"),
		ErrorCode:               r.ErrorCode,
		LLMModel:                r.LLMModel,
		NotFiled:                r.NotFiled,
		SeverityNeedsPerson:     r.SeverityNeedsPerson,
		OlderInformation:        r.OlderInformation,
		Answer:                  r.Answer,
		Waiting:                 r.Waiting,
		State:                   r.State,
		NeedsLook:               r.NeedsLook,
		Look:                    r.Look,
		GivenBy:                 r.GivenBy,
		Automatic:               r.Automatic,
	}
	// Like what was sent and what it cost.
	if middleware.HasPermission(ctx, string(permission.AITriageRead)) {
		resp.Settings = r.Settings
	}
	// Like the automation itself.
	if middleware.HasPermission(ctx, string(permission.AutomationsRead)) &&
		(h.modules == nil || h.modules.IsReadable(ctx, middleware.GetTenantID(ctx), moduledom.ModuleWorkflows)) {
		resp.Rule = r.Rule
	}
	if r.CompletedAt != nil {
		resp.CompletedAt = r.CompletedAt.Format("2006-01-02T15:04:05Z")
	}
	if r.LastAnswer != nil {
		last := h.toTriageResponse(ctx, r.LastAnswer)
		resp.LastAnswer = &last
	}
	return resp
}

// Error codes of the AI triage answers the web UI acts on (it shows the
// reason and the place to fix it).
const (
	// aiErrPlatformNotConfigured: platform AI is not set up (the platform
	// administrator sets it up in the console).
	aiErrPlatformNotConfigured apierror.Code = "AI_PLATFORM_NOT_CONFIGURED"
	// aiErrDisabled: AI triage is off for the organization (an organization
	// administrator turns it on in Settings > AI).
	aiErrDisabled apierror.Code = "AI_DISABLED"
	// aiErrOwnProviderNotAllowed: the platform no longer allows organizations
	// to use their own AI provider.
	aiErrOwnProviderNotAllowed apierror.Code = "AI_OWN_PROVIDER_NOT_ALLOWED"
	// aiErrPolicyRestricted: the organization's AI data policy keeps this
	// finding on the platform (pentest TLP limit, campaign with AI off).
	aiErrPolicyRestricted apierror.Code = "AI_POLICY_RESTRICTED"
	// aiErrUseCaseOff: the organization turned the triage AI use case off
	// (Settings > AI > Use cases).
	aiErrUseCaseOff apierror.Code = "AI_USE_CASE_OFF"
	// aiErrAIAgentOnIt: an AI agent somebody connected checks the finding now.
	aiErrAIAgentOnIt apierror.Code = "AI_AGENT_ON_IT"
)

func (h *AITriageHandler) handleServiceError(w http.ResponseWriter, err error) {
	if writeQueueError(w, err) || writeUniqueConflict(w, err) {
		return
	}
	switch {
	case errors.Is(err, ailimitapp.ErrLoosening):
		writeAILooseningRefused(w)
	case errors.Is(err, aitriage.ErrPlatformAINotSetUp):
		apierror.New(http.StatusServiceUnavailable, aiErrPlatformNotConfigured,
			"AI is not set up on this installation. A platform administrator sets up the AI provider in the console.").WriteJSON(w)

	case errors.Is(err, aitriage.ErrAIDisabled):
		apierror.New(http.StatusForbidden, aiErrDisabled,
			"AI triage is turned off for this organization. An organization administrator turns it on in Settings > AI.").WriteJSON(w)

	case errors.Is(err, aitriage.ErrOwnProviderNotAllowed):
		apierror.New(http.StatusForbidden, aiErrOwnProviderNotAllowed,
			"The platform does not allow organizations to use their own AI provider. Switch the AI source to the platform in Settings > AI.").WriteJSON(w)

	case errors.Is(err, aitriage.ErrUseCaseOff):
		apierror.New(http.StatusForbidden, aiErrUseCaseOff,
			"AI triage is turned off for this organization's use cases. An owner or administrator turns it on in Settings > AI > Use cases.").WriteJSON(w)

	case errors.Is(err, aitriage.ErrAIAgentOnIt):
		apierror.New(http.StatusConflict, aiErrAIAgentOnIt,
			"An AI agent is checking this finding now. The finding shows which one and who gave it.").WriteJSON(w)

	case errors.Is(err, aitriage.ErrPolicyRestricted):
		apierror.New(http.StatusForbidden, aiErrPolicyRestricted,
			"Your organization's AI data policy keeps this finding away from AI (pentest campaign above the TLP limit for AI, or AI turned off for the campaign).").WriteJSON(w)

	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Triage result").WriteJSON(w)

	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest("Invalid request").WriteJSON(w)

	case errors.Is(err, shared.ErrForbidden):
		apierror.Forbidden("You don't have permission to access AI triage for this resource").WriteJSON(w)

	default:
		h.logger.Error("service error", "error", err)
		apierror.InternalServerError("AI triage failed. Please try again later.").WriteJSON(w)
	}
}

// GetConfig handles GET /api/v1/ai-triage/config
// Returns the AI configuration info for the current tenant.
// If service is not available, returns a disabled config instead of error.
func (h *AITriageHandler) GetConfig(w http.ResponseWriter, r *http.Request) {
	// For config endpoint, if service is not available, return disabled config
	// This allows UI to check feature availability without getting an error
	if h.triageService == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"mode":                   "disabled",
			"provider":               "",
			"model":                  "",
			"is_enabled":             false,
			"auto_triage_enabled":    false,
			"auto_triage_severities": nil,
			"monthly_token_limit":    0,
			"tokens_used_this_month": 0,
		})
		return
	}

	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	config, err := h.ConfigOf(r.Context(), tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(config)
}
