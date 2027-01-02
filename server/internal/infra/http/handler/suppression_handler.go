package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/suppression"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// SuppressionHandler handles suppression rule HTTP requests.
type SuppressionHandler struct {
	service      *suppression.Service
	logger       *logger.Logger
	auditService *auditapp.AuditService
}

// SetAuditService wires the tenant audit log (approvals are recorded there; a
// self-approval at Critical severity). Nil-safe.
func (h *SuppressionHandler) SetAuditService(s *auditapp.AuditService) {
	h.auditService = s
}

// NewSuppressionHandler creates a new suppression handler.
func NewSuppressionHandler(svc *suppression.Service, log *logger.Logger) *SuppressionHandler {
	return &SuppressionHandler{
		service: svc,
		logger:  log,
	}
}

// SuppressionRuleResponse represents a suppression rule in API responses.
type SuppressionRuleResponse struct {
	ID              string  `json:"id"`
	TenantID        string  `json:"tenant_id"`
	Name            string  `json:"name"`
	Description     string  `json:"description,omitempty"`
	SuppressionType string  `json:"suppression_type"`
	RuleID          string  `json:"rule_id,omitempty"`
	ToolName        string  `json:"tool_name,omitempty"`
	PathPattern     string  `json:"path_pattern,omitempty"`
	AssetID         *string `json:"asset_id,omitempty"`
	Status          string  `json:"status"`
	// CoversEverything marks a stored rule no criterion narrows. A new one is
	// refused.
	CoversEverything bool   `json:"covers_everything,omitempty"`
	RequestedBy      string `json:"requested_by"`
	// RequestedByActor names a requester that is not a user (a CI job).
	RequestedByActor string  `json:"requested_by_actor,omitempty"`
	RequestedAt      string  `json:"requested_at"`
	ApprovedBy       *string `json:"approved_by,omitempty"`
	ApprovedAt       *string `json:"approved_at,omitempty"`
	RejectedBy       *string `json:"rejected_by,omitempty"`
	RejectedAt       *string `json:"rejected_at,omitempty"`
	RejectionReason  string  `json:"rejection_reason,omitempty"`
	// DeletedAt and DeletedBy are set when the rule was deleted (status
	// deleted): it is kept read-only and never matches a finding.
	DeletedAt *string `json:"deleted_at,omitempty"`
	DeletedBy *string `json:"deleted_by,omitempty"`
	ExpiresAt *string `json:"expires_at,omitempty"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
	// ReviewFlaggedAt is set when the platform gave the rule an end it did
	// not have; ReviewReason says why (no_end_date). The flag clears when a
	// person edits the rule.
	ReviewFlaggedAt *string `json:"review_flagged_at,omitempty"`
	ReviewReason    string  `json:"review_reason,omitempty"`
	// ReasonCode is the rule's structured reason; Tier, ApprovalsRequired
	// and ApprovalsCollected come from the approval policy.
	ReasonCode         string `json:"reason_code,omitempty"`
	Tier               string `json:"tier,omitempty" enums:"single,peer,security,dual"`
	ApprovalsRequired  int    `json:"approvals_required"`
	ApprovalsCollected int    `json:"approvals_collected"`
	// NeedsTier (read of one rule in force): more people must approve the
	// rule before it closes every finding the caller sees that it matches;
	// absent when enough did. WaitingFindings is how many of those findings
	// are open now, in the caller's data scope (at least that many when
	// WaitingCapped).
	NeedsTier       string `json:"needs_tier,omitempty" enums:"peer,security,dual"`
	WaitingFindings *int   `json:"waiting_findings,omitempty"`
	WaitingCapped   bool   `json:"waiting_capped,omitempty"`
	// BelowLevel (list and read): the rule is in force and was approved by
	// fewer people than the organization's level asks of every rule.
	BelowLevel bool `json:"below_level,omitempty"`
	// ViewerApprovalRefusal (read of one rule that waits for an approval,
	// approvers only): why the caller cannot approve it now; absent when they
	// can.
	ViewerApprovalRefusal *SuppressionApprovalRefusal `json:"viewer_approval_refusal,omitempty"`
}

// toSuppressionRuleResponse converts a domain rule to API response.
func toSuppressionRuleResponse(r *suppression.Rule) SuppressionRuleResponse {
	resp := SuppressionRuleResponse{
		ReasonCode:         r.ReasonCode(),
		Tier:               r.Tier(),
		ApprovalsRequired:  r.RequiredApprovals(),
		ApprovalsCollected: r.ApprovalsCollected(),
		ID:                 r.ID().String(),
		TenantID:           r.TenantID().String(),
		Name:               r.Name(),
		Description:        r.Description(),
		SuppressionType:    string(r.SuppressionType()),
		RuleID:             r.RuleID(),
		ToolName:           r.ToolName(),
		PathPattern:        r.PathPattern(),
		Status:             string(r.Status()),
		CoversEverything:   r.CoversEverything(),
		RequestedBy:        r.RequestedBy().StringOrEmpty(),
		RequestedByActor:   r.RequestedByActor(),
		RequestedAt:        r.RequestedAt().Format(time.RFC3339),
		RejectionReason:    r.RejectionReason(),
		CreatedAt:          r.CreatedAt().Format(time.RFC3339),
		// Full precision: an approval sends this back as the version it
		// reviewed, and two edits in the same second must not look equal.
		UpdatedAt: r.UpdatedAt().Format(time.RFC3339Nano),
	}

	if r.AssetID() != nil {
		s := r.AssetID().String()
		resp.AssetID = &s
	}
	if r.ApprovedBy() != nil {
		s := r.ApprovedBy().String()
		resp.ApprovedBy = &s
	}
	if r.ApprovedAt() != nil {
		s := r.ApprovedAt().Format(time.RFC3339)
		resp.ApprovedAt = &s
	}
	if r.RejectedBy() != nil {
		s := r.RejectedBy().String()
		resp.RejectedBy = &s
	}
	if r.RejectedAt() != nil {
		s := r.RejectedAt().Format(time.RFC3339)
		resp.RejectedAt = &s
	}
	if r.DeletedAt() != nil {
		s := r.DeletedAt().Format(time.RFC3339)
		resp.DeletedAt = &s
	}
	if r.DeletedBy() != nil {
		s := r.DeletedBy().String()
		resp.DeletedBy = &s
	}
	if r.ExpiresAt() != nil {
		s := r.ExpiresAt().Format(time.RFC3339)
		resp.ExpiresAt = &s
	}
	if r.ReviewFlaggedAt() != nil {
		s := r.ReviewFlaggedAt().Format(time.RFC3339)
		resp.ReviewFlaggedAt = &s
		resp.ReviewReason = r.ReviewReason()
	}

	return resp
}

// CreateSuppressionRuleRequest represents a request to create a suppression rule.
// The fields marked required are refused when missing (the service checks
// them); the contract marks them so a client typed by it cannot leave one out.
type CreateSuppressionRuleRequest struct {
	Name string `json:"name" validate:"required"`
	// Description is the note: why the rule is safe. Required; the approval
	// policy may ask for a minimum length.
	Description string `json:"description" validate:"required"`
	// SuppressionType: false_positive, accepted_risk or wont_fix.
	SuppressionType string  `json:"suppression_type" validate:"required" enums:"false_positive,accepted_risk,wont_fix"`
	RuleID          string  `json:"rule_id,omitempty"`
	ToolName        string  `json:"tool_name,omitempty"`
	PathPattern     string  `json:"path_pattern,omitempty"`
	AssetID         *string `json:"asset_id,omitempty"`
	ExpiresAt       *string `json:"expires_at,omitempty"`
	// ReasonCode is required: a false-positive justification for a
	// false_positive rule, an accepted-risk reason otherwise (the finding
	// closure reason catalog).
	ReasonCode string `json:"reason_code" validate:"required"`
}

// CreateRule handles POST /api/v1/suppressions
// @Summary      Create a suppression rule
// @Description  A new rule matches findings by rule ID, path pattern, tool or asset (at least one of rule_id, path_pattern, asset_id, and not a pattern that fits everything) and says why it is safe with a reason code from the closure reason catalog of its type and a note. It is created pending approval, or approved at once when the organization's approval level lets its requester decide alone; when that approval fails the rule is saved and the answer has status pending. It ends at expires_at (default 90 days, at most 365).
// @Tags         Suppressions
// @Accept       json
// @Produce      json
// @Param        body  body      CreateSuppressionRuleRequest  true  "Rule"
// @Success      201   {object}  SuppressionRuleResponse
// @Failure      400   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /suppressions [post]
func (h *SuppressionHandler) CreateRule(w http.ResponseWriter, r *http.Request) {
	var req CreateSuppressionRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	userUUID, err := shared.IDFromString(userID)
	if err != nil {
		apierror.BadRequest("Invalid user ID").WriteJSON(w)
		return
	}

	// Parse asset ID if provided
	var assetID *shared.ID
	if req.AssetID != nil && *req.AssetID != "" {
		id, err := shared.IDFromString(*req.AssetID)
		if err != nil {
			apierror.BadRequest("Invalid asset ID").WriteJSON(w)
			return
		}
		assetID = &id
	}

	input := suppression.CreateRuleInput{
		TenantID:        tenantUUID,
		Name:            req.Name,
		Description:     req.Description,
		SuppressionType: suppression.SuppressionType(req.SuppressionType),
		RuleID:          req.RuleID,
		ToolName:        req.ToolName,
		PathPattern:     req.PathPattern,
		AssetID:         assetID,
		RequestedBy:     userUUID,
		ExpiresAt:       req.ExpiresAt,
		ReasonCode:      req.ReasonCode,
	}

	rule, err := h.service.CreateRule(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	h.auditRuleCreated(r, rule)
	h.logger.Info("suppression rule created",
		"rule_id", rule.ID().String(),
		"user_id", userID,
		"tenant_id", tenantID,
	)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(toSuppressionRuleResponse(rule))
}

// ListRules handles GET /api/v1/suppressions
func (h *SuppressionHandler) ListRules(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	// Parse query parameters
	filter := suppression.RuleFilter{}

	if status := r.URL.Query().Get("status"); status != "" {
		s := suppression.RuleStatus(status)
		filter.Status = &s
	}

	if toolName := r.URL.Query().Get("tool_name"); toolName != "" {
		filter.ToolName = &toolName
	}

	rules, err := h.service.ListRules(r.Context(), tenantUUID, filter)
	if err == nil {
		// A person sees organization-wide rules and the rules bound to an asset
		// in their data scope.
		rules, err = h.service.VisibleRules(r.Context(), tenantUUID, rules)
	}
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	below, err := h.service.BelowLevel(r.Context(), tenantUUID, rules)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	response := make([]SuppressionRuleResponse, len(rules))
	for i, rule := range rules {
		response[i] = toSuppressionRuleResponse(rule)
		response[i].BelowLevel = below[rule.ID()]
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"data":  response,
		"total": len(response),
	})
}

// UpdateSuppressionRuleRequest represents a request to update a suppression rule.
type UpdateSuppressionRuleRequest struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	RuleID      *string `json:"rule_id,omitempty"`
	ToolName    *string `json:"tool_name,omitempty"`
	PathPattern *string `json:"path_pattern,omitempty"`
	ExpiresAt   *string `json:"expires_at,omitempty"`
}

// UpdateRule handles PUT /api/v1/suppressions/{id}
func (h *SuppressionHandler) UpdateRule(w http.ResponseWriter, r *http.Request) {
	ruleID := r.PathValue("id")
	if ruleID == "" {
		apierror.BadRequest("Rule ID is required").WriteJSON(w)
		return
	}

	var req UpdateSuppressionRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	ruleUUID, err := shared.IDFromString(ruleID)
	if err != nil {
		apierror.BadRequest("Invalid rule ID").WriteJSON(w)
		return
	}

	userUUID, err := shared.IDFromString(userID)
	if err != nil {
		apierror.BadRequest("Invalid user ID").WriteJSON(w)
		return
	}

	input := suppression.UpdateRuleInput{
		TenantID:    tenantUUID,
		RuleID:      ruleUUID,
		Name:        req.Name,
		Description: req.Description,
		RuleIDPat:   req.RuleID,
		ToolName:    req.ToolName,
		PathPattern: req.PathPattern,
		ExpiresAt:   req.ExpiresAt,
		UpdatedBy:   userUUID,
	}

	rule, before, err := h.service.UpdateRuleWithBefore(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	h.auditRuleUpdated(r, rule, before)
	h.auditApprovedAlone(r, rule, "Suppression rule approved after an edit by its requester: the organization's approval level lets them decide alone")
	h.logger.Info("suppression rule updated",
		"rule_id", ruleID,
		"updated_by", userID,
		"tenant_id", tenantID,
	)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(toSuppressionRuleResponse(rule))
}

// GetRule handles GET /api/v1/suppressions/{id}
func (h *SuppressionHandler) GetRule(w http.ResponseWriter, r *http.Request) {
	ruleID := r.PathValue("id")
	if ruleID == "" {
		apierror.BadRequest("Rule ID is required").WriteJSON(w)
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())
	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	ruleUUID, err := shared.IDFromString(ruleID)
	if err != nil {
		apierror.BadRequest("Invalid rule ID").WriteJSON(w)
		return
	}

	rule, err := h.service.GetRule(r.Context(), tenantUUID, ruleUUID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	resp := toSuppressionRuleResponse(rule)
	short, err := h.service.Shortfall(r.Context(), rule)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	if short != nil {
		resp.NeedsTier, resp.WaitingFindings, resp.WaitingCapped = string(short.Needs), &short.Waiting, short.Capped
	}
	below, err := h.service.BelowLevel(r.Context(), tenantUUID, []*suppression.Rule{rule})
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	resp.BelowLevel = below[rule.ID()]
	// An approver learns before clicking Approve when the policy will refuse
	// them (they requested it, they own the matched asset, they already
	// signed). Only code and reason travel; Approve re-checks everything.
	if (rule.Status() == suppression.RuleStatusPending || short != nil) && middleware.HasPermission(r.Context(), permission.SuppressionsApprove.String()) {
		if viewer, err := shared.IDFromString(middleware.GetUserID(r.Context())); err == nil {
			if ref := h.service.ApprovalRefusal(r.Context(), rule, viewer); ref != nil {
				resp.ViewerApprovalRefusal = &SuppressionApprovalRefusal{Code: ref.Code, Reason: ref.Reason}
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// SuppressionApprovalRefusal is why the caller cannot approve a pending rule
// now: an approval policy code (APPROVER_NOT_ELIGIBLE, NO_ELIGIBLE_APPROVER)
// and its reason (requester, editor, asset_owner, already_signed, ...).
type SuppressionApprovalRefusal struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

// ApproveRuleRequest represents a request to approve a rule.
type ApproveRuleRequest struct {
	// ReviewedUpdatedAt is the rule's updated_at exactly as the approver last
	// loaded it. The approval is refused (409) if the rule changed since.
	ReviewedUpdatedAt string `json:"reviewed_updated_at"`
	// SelfApprovalReason and TOTPCode: the owner approves their own rule
	// because no other approver exists; both are required then, and the
	// code must be fresh from the owner's authenticator app.
	SelfApprovalReason string `json:"self_approval_reason,omitempty"`
	TOTPCode           string `json:"totp_code,omitempty"`
}

// ApproveRule handles POST /api/v1/suppressions/{id}/approve
func (h *SuppressionHandler) ApproveRule(w http.ResponseWriter, r *http.Request) {
	ruleID := r.PathValue("id")
	if ruleID == "" {
		apierror.BadRequest("Rule ID is required").WriteJSON(w)
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	ruleUUID, err := shared.IDFromString(ruleID)
	if err != nil {
		apierror.BadRequest("Invalid rule ID").WriteJSON(w)
		return
	}

	userUUID, err := shared.IDFromString(userID)
	if err != nil {
		apierror.BadRequest("Invalid user ID").WriteJSON(w)
		return
	}

	var req ApproveRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if len(req.SelfApprovalReason) > 1000 || len(req.TOTPCode) > 16 {
		apierror.BadRequest("self_approval_reason is at most 1000 characters").WriteJSON(w)
		return
	}
	input := suppression.ApproveRuleInput{
		TenantID:           tenantUUID,
		RuleID:             ruleUUID,
		ApprovedBy:         userUUID,
		SelfApprovalReason: req.SelfApprovalReason,
		TOTPCode:           req.TOTPCode,
	}
	if req.ReviewedUpdatedAt != "" {
		reviewed, err := time.Parse(time.RFC3339Nano, req.ReviewedUpdatedAt)
		if err != nil {
			apierror.BadRequest("reviewed_updated_at must be the rule's updated_at (RFC 3339)").WriteJSON(w)
			return
		}
		input.ReviewedUpdatedAt = &reviewed
	}

	result, err := h.service.ApproveRule(r.Context(), input)
	if err != nil {
		if suppression.IsSelfApprovalRefusal(err) {
			h.auditSelfApprovalRefused(r, ruleID, err)
		}
		if ref, ok := approvalpolicy.IsRefusal(err); ok {
			h.auditPolicyRefusal(r, ruleID, ref.Reason)
			status := http.StatusForbidden
			if ref.Code == approvalpolicy.CodeNoEligibleApprover {
				status = http.StatusConflict
			}
			apierror.New(status, apierror.Code(ref.Code), ref.Error()).
				WithDetails(map[string]string{"reason": ref.Reason}).WriteJSON(w)
			return
		}
		if middleware.WriteStepUpError(w, err, authapp.StepUpWindow) {
			return
		}
		h.handleServiceError(w, err)
		return
	}
	rule := result.Rule
	h.auditApproval(r, result)

	h.logger.Info("suppression rule approved",
		"rule_id", ruleID,
		"approved_by", userID,
		"tenant_id", tenantID,
		"applied_findings", result.AppliedFindings,
		"capped", result.Capped,
	)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(ApproveSuppressionRuleResponse{
		SuppressionRuleResponse: toSuppressionRuleResponse(rule),
		AppliedFindings:         result.AppliedFindings,
		Capped:                  result.Capped,
	})
}

// ApproveSuppressionRuleResponse is the approved rule plus what the approval
// did to existing findings.
type ApproveSuppressionRuleResponse struct {
	SuppressionRuleResponse
	// AppliedFindings is the number of open findings the approval gave the
	// rule's disposition (false_positive or accepted).
	AppliedFindings int `json:"applied_findings"`
	// Capped: more open findings matched than one approval changes; the rest
	// stay open.
	Capped bool `json:"capped"`
}

// SuppressionRulePreviewResponse is what approving a rule would do now.
type SuppressionRulePreviewResponse struct {
	// MatchingOpenFindings is the number of the organization's open findings
	// the rule matches and an approval would close, at most Limit.
	MatchingOpenFindings int `json:"matching_open_findings"`
	// Capped: more than Limit match; an approval closes Limit of them.
	Capped bool `json:"capped"`
	Limit  int  `json:"limit"`
	// InScopeFindings is how many of those are on assets the caller's data
	// scope covers (at most Limit); Sample lists the first few of them.
	// Findings outside the caller's scope are only in MatchingOpenFindings.
	InScopeFindings int                             `json:"in_scope_findings"`
	Sample          []SuppressionPreviewFindingResp `json:"sample"`
}

// SuppressionPreviewFindingResp is one finding of a preview sample.
type SuppressionPreviewFindingResp struct {
	ID        string `json:"id"`
	AssetID   string `json:"asset_id"`
	AssetName string `json:"asset_name,omitempty"`
	RuleID    string `json:"rule_id,omitempty"`
	FilePath  string `json:"file_path,omitempty"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
}

// PreviewRule handles GET /api/v1/suppressions/{id}/preview: the number of
// open findings an approval would close. The count is organization-wide, as
// the approval is, so the route is gated like the approval itself; the sample
// and the in-scope count only cover the caller's data scope.
// @Summary      Preview a suppression rule's approval
// @Description  The number of the organization's open findings the rule matches and an approval would close now (at most limit; capped when more match). Organization-wide, like the approval; needs findings:suppressions:approve. in_scope_findings and sample cover only the findings on assets the caller's data scope admits.
// @Tags         Suppressions
// @Produce      json
// @Param        id   path      string  true  "Suppression rule ID"
// @Success      200  {object}  SuppressionRulePreviewResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /suppressions/{id}/preview [get]
func (h *SuppressionHandler) PreviewRule(w http.ResponseWriter, r *http.Request) {
	tenantUUID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}
	ruleUUID, err := shared.IDFromString(r.PathValue("id"))
	if err != nil {
		apierror.BadRequest("Invalid rule ID").WriteJSON(w)
		return
	}

	preview, err := h.service.PreviewRule(r.Context(), tenantUUID, ruleUUID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	// The approver may approve without being allowed to read findings: the
	// examples are finding data, so they need findings:read as well (the
	// counts stay).
	examples := preview.Sample
	if !middleware.HasPermission(r.Context(), permission.FindingsRead.String()) {
		examples = nil
	}
	sample := make([]SuppressionPreviewFindingResp, 0, len(examples))
	for _, f := range examples {
		sample = append(sample, SuppressionPreviewFindingResp{
			ID: f.ID.String(), AssetID: f.AssetID.String(), AssetName: f.AssetName, RuleID: f.RuleID,
			FilePath: f.FilePath, Title: f.Title, Severity: f.Severity, Status: f.Status,
		})
	}
	json.NewEncoder(w).Encode(SuppressionRulePreviewResponse{
		MatchingOpenFindings: preview.MatchingOpenFindings,
		Capped:               preview.Capped,
		Limit:                preview.Limit,
		InScopeFindings:      preview.InScopeFindings,
		Sample:               sample,
	})
}

// auditApproval records the approval in the tenant audit log. A self-approval
// (B16) is Critical.
func (h *SuppressionHandler) auditApproval(r *http.Request, result *suppression.ApproveResult) {
	if h.auditService == nil {
		return
	}
	rule := result.Rule
	action, msg := auditdom.ActionSuppressionRuleApproved, "Suppression rule approved"
	if result.Pending {
		action = auditdom.ActionSuppressionRuleSigned
		msg = fmt.Sprintf("Suppression rule approved by one approver (%d of %d); it needs more approvals",
			result.ApprovalsCollected, result.ApprovalsRequired)
	}
	raisedFrom := string(rule.RaisedFrom())
	if raisedFrom != "" && !result.Pending {
		msg = "Suppression rule in force approved by more people, as the approval levels ask now"
	}
	if result.SelfApproved {
		action = auditdom.ActionSuppressionRuleSelfApproved
		msg = "Suppression rule approved by the person who requested or changed it (the owner, the only eligible approver) with a fresh authenticator code"
	}
	actx := auditapp.AuditContext{
		TenantID:   middleware.GetTenantID(r.Context()),
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
	event := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeSuppressionRule, rule.ID().String()).
		WithResourceName(rule.Name()).
		WithMessage(msg).
		WithMetadata("suppression_type", string(rule.SuppressionType())).
		WithMetadata("requested_by", rule.RequestedBy().StringOrEmpty()).
		WithMetadata("applied_findings", result.AppliedFindings).
		WithMetadata("capped", result.Capped).
		WithSeverity(auditdom.SeverityForAction(action))
	if raisedFrom != "" {
		event = event.WithMetadata("raised_from", raisedFrom)
	}
	if err := h.auditService.LogEvent(r.Context(), actx, event); err != nil {
		h.logger.Warn("failed to audit suppression approval", "error", err)
	}
}

// auditRuleCreated records who asked for a rule and what it hides. When the
// organization's level let the requester decide alone, the rule applies
// already: that approval is an entry of its own.
func (h *SuppressionHandler) auditRuleCreated(r *http.Request, rule *suppression.Rule) {
	changes := auditdom.NewChanges()
	for k, v := range rule.AuditFields() {
		changes.SetAfter(k, auditRuleValue(k, v))
	}
	h.auditRuleEvent(r, rule, auditdom.ActionSuppressionRuleCreated, "Suppression rule requested", changes, nil)
	h.auditApprovedAlone(r, rule, "Suppression rule approved at creation by its requester: the organization's approval level lets them decide alone")
}

// auditApprovedAlone records that a create or an edit put the rule in force
// without another person, at high severity. A rule that still waits has no
// such entry.
func (h *SuppressionHandler) auditApprovedAlone(r *http.Request, rule *suppression.Rule, msg string) {
	if rule.Status() != suppression.RuleStatusApproved {
		return
	}
	h.auditRuleEvent(r, rule, auditdom.ActionSuppressionRuleApproved, msg, nil,
		map[string]any{"decided_alone": true, "tier": rule.Tier(), "requested_by": rule.RequestedBy().StringOrEmpty(),
			"suppression_type": string(rule.SuppressionType())})
}

// auditRuleValue is a rule's field as the audit log keeps it. An entry stays
// when the rule is edited, and its readers need not be readers of rules: the
// note is free text and is never copied (the entry says it is there or
// changed), and a secret in another field is masked.
func auditRuleValue(field string, v any) any {
	text, ok := v.(string)
	if !ok {
		return v
	}
	if field == suppression.AuditFieldDescription {
		return auditapp.RedactedChange
	}
	return safetext.RedactSecrets(text)
}

// auditRuleUpdated records the fields an edit changed, before and after. An
// edit that changed nothing is not recorded.
func (h *SuppressionHandler) auditRuleUpdated(r *http.Request, rule *suppression.Rule, before map[string]any) {
	changes, after := auditdom.NewChanges(), rule.AuditFields()
	for k, v := range after {
		if before[k] != v {
			changes.Set(k, auditRuleValue(k, before[k]), auditRuleValue(k, v))
		}
	}
	for k, v := range before {
		if _, kept := after[k]; !kept {
			changes.Set(k, auditRuleValue(k, v), nil)
		}
	}
	if changes.IsEmpty() {
		return
	}
	h.auditRuleEvent(r, rule, auditdom.ActionSuppressionRuleUpdated, "Suppression rule updated", changes, nil)
}

// auditRuleEvent writes one entry about a rule to the organization's audit
// log. The fail-closed row is the rule's own trail, written in the
// transaction of the change; this is the copy the organization can read.
func (h *SuppressionHandler) auditRuleEvent(r *http.Request, rule *suppression.Rule, action auditdom.Action, msg string,
	changes *auditdom.Changes, metadata map[string]any) {
	if h.auditService == nil {
		return
	}
	actx := auditapp.AuditContext{
		TenantID:   middleware.GetTenantID(r.Context()),
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
	event := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeSuppressionRule, rule.ID().String()).
		WithResourceName(safetext.RedactSecrets(rule.Name())).
		WithMessage(msg).
		WithSeverity(auditdom.SeverityForAction(action))
	if metadata["decided_alone"] == true {
		event = event.WithSeverity(auditdom.SeverityHigh)
	}
	if changes != nil {
		event = event.WithChanges(changes)
	}
	for k, v := range metadata {
		event = event.WithMetadata(k, v)
	}
	auditapp.RecordOrWarn(r.Context(), h.logger, h.auditService, actx, event)
}

// auditRuleDeleted records the deletion in the tenant audit log. The
// fail-closed row (who deleted it) is the rule's own audit trail, written in
// the delete's transaction; this is the tenant-visible copy of it.
func (h *SuppressionHandler) auditRuleDeleted(r *http.Request, ruleID string) {
	if h.auditService == nil {
		return
	}
	actx := auditapp.AuditContext{
		TenantID:   middleware.GetTenantID(r.Context()),
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
	event := auditapp.NewSuccessEvent(auditdom.ActionSuppressionRuleDeleted, auditdom.ResourceTypeSuppressionRule, ruleID).
		WithMessage("Suppression rule deleted; the findings it hid were reopened unless another rule covers them").
		WithSeverity(auditdom.SeverityForAction(auditdom.ActionSuppressionRuleDeleted))
	auditapp.RecordOrWarn(r.Context(), h.logger, h.auditService, actx, event)
}

// MarkReviewed handles POST /api/v1/suppressions/{id}/reviewed: an approver
// clears the review flag of a rule the platform gave an end it did not have.
// The rule keeps its end. Audited with the flag before and after.
// @Summary      Clear a suppression rule's review flag
// @Description  An approver confirms they reviewed a rule flagged because it had no end date. The rule keeps its end; 409 when the rule is not flagged. Needs findings:suppressions:approve.
// @Tags         Suppressions
// @Produce      json
// @Param        id   path      string  true  "Suppression rule ID"
// @Success      200  {object}  SuppressionRuleResponse
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /suppressions/{id}/reviewed [post]
func (h *SuppressionHandler) MarkReviewed(w http.ResponseWriter, r *http.Request) {
	tenantUUID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}
	ruleUUID, err := shared.IDFromString(r.PathValue("id"))
	if err != nil {
		apierror.BadRequest("Invalid rule ID").WriteJSON(w)
		return
	}
	userUUID, err := shared.IDFromString(middleware.GetUserID(r.Context()))
	if err != nil {
		apierror.BadRequest("Invalid user ID").WriteJSON(w)
		return
	}
	// The body is optional: the rule's own requester sends a reason and a
	// fresh authenticator code (the sole-approver path).
	var req MarkReviewedRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			apierror.BadRequest("invalid request body").WriteJSON(w)
			return
		}
	}
	rule, flaggedAt, reason, err := h.service.MarkReviewed(r.Context(), suppression.MarkReviewedInput{
		TenantID: tenantUUID, RuleID: ruleUUID, By: userUUID,
		SelfApprovalReason: req.SelfApprovalReason, TOTPCode: req.TOTPCode,
	})
	if err != nil {
		if suppression.IsSelfApprovalRefusal(err) || errors.Is(err, suppression.ErrSelfApprovalAfterRemoval) {
			h.auditReviewRefusal(r, tenantUUID, userUUID, ruleUUID, err)
		}
		h.handleServiceError(w, err)
		return
	}
	if h.auditService != nil {
		actx := auditapp.AuditContext{
			TenantID:   tenantUUID.String(),
			ActorID:    userUUID.String(),
			ActorEmail: auditActorEmail(r.Context()),
			ActorIP:    getClientIP(r),
			UserAgent:  r.UserAgent(),
			RequestID:  middleware.GetRequestID(r.Context()),
		}
		changes := auditdom.NewChanges().
			Set("review_flagged_at", flaggedAt.UTC().Format(time.RFC3339), nil).
			Set("review_reason", reason, "")
		event := auditapp.NewSuccessEvent(auditdom.ActionSuppressionRuleReviewed, auditdom.ResourceTypeSuppressionRule, rule.ID().String()).
			WithResourceName(rule.Name()).
			WithChanges(changes).
			WithMessage("Suppression rule review flag cleared").
			WithSeverity(auditdom.SeverityForAction(auditdom.ActionSuppressionRuleReviewed))
		if err := h.auditService.LogEvent(r.Context(), actx, event); err != nil {
			h.logger.Warn("failed to audit suppression review", "error", err)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(toSuppressionRuleResponse(rule))
}

// auditSelfApprovalRefused records a refused own approval at High: the
// signal of someone trying to bypass the second approver.
func (h *SuppressionHandler) auditSelfApprovalRefused(r *http.Request, ruleID string, cause error) {
	if h.auditService == nil {
		return
	}
	actx := auditapp.AuditContext{
		TenantID:   middleware.GetTenantID(r.Context()),
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
	action := auditdom.ActionSuppressionRuleSelfApprovalRefused
	event := auditapp.NewFailureEvent(action, auditdom.ResourceTypeSuppressionRule, ruleID, cause).
		WithMessage("Own approval of a suppression rule refused").
		WithSeverity(auditdom.SeverityForAction(action))
	if err := h.auditService.LogEvent(r.Context(), actx, event); err != nil {
		h.logger.Warn("failed to audit refused suppression self-approval", "error", err)
	}
}

// RejectRuleRequest represents a request to reject a rule.
type RejectRuleRequest struct {
	Reason string `json:"reason"`
}

// RejectRule handles POST /api/v1/suppressions/{id}/reject
func (h *SuppressionHandler) RejectRule(w http.ResponseWriter, r *http.Request) {
	ruleID := r.PathValue("id")
	if ruleID == "" {
		apierror.BadRequest("Rule ID is required").WriteJSON(w)
		return
	}

	var req RejectRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	ruleUUID, err := shared.IDFromString(ruleID)
	if err != nil {
		apierror.BadRequest("Invalid rule ID").WriteJSON(w)
		return
	}

	userUUID, err := shared.IDFromString(userID)
	if err != nil {
		apierror.BadRequest("Invalid user ID").WriteJSON(w)
		return
	}

	input := suppression.RejectRuleInput{
		TenantID:   tenantUUID,
		RuleID:     ruleUUID,
		RejectedBy: userUUID,
		Reason:     req.Reason,
	}

	rule, err := h.service.RejectRule(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	h.auditRuleEvent(r, rule, auditdom.ActionSuppressionRuleRejected, "Suppression rule rejected", nil,
		map[string]any{"requested_by": rule.RequestedBy().StringOrEmpty()})
	h.logger.Info("suppression rule rejected",
		"rule_id", ruleID,
		"rejected_by", userID,
		"tenant_id", tenantID,
		"reason", req.Reason,
	)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(toSuppressionRuleResponse(rule))
}

// DeleteRule handles DELETE /api/v1/suppressions/{id}
func (h *SuppressionHandler) DeleteRule(w http.ResponseWriter, r *http.Request) {
	ruleID := r.PathValue("id")
	if ruleID == "" {
		apierror.BadRequest("Rule ID is required").WriteJSON(w)
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}

	ruleUUID, err := shared.IDFromString(ruleID)
	if err != nil {
		apierror.BadRequest("Invalid rule ID").WriteJSON(w)
		return
	}

	userUUID, err := shared.IDFromString(userID)
	if err != nil {
		apierror.BadRequest("Invalid user ID").WriteJSON(w)
		return
	}

	if err := h.service.DeleteRule(r.Context(), tenantUUID, ruleUUID, userUUID); err != nil {
		h.handleServiceError(w, err)
		return
	}

	h.auditRuleDeleted(r, ruleID)
	h.logger.Info("suppression rule deleted",
		"rule_id", ruleID,
		"deleted_by", userID,
		"tenant_id", tenantID,
	)

	w.WriteHeader(http.StatusNoContent)
}

// ListActiveRules handles GET /api/v1/suppressions/active, the user-facing
// view of a tenant's active rules (tenant from the JWT). Sensors read the same
// rules from GET /api/v2/sensor/suppressions.
func (h *SuppressionHandler) ListActiveRules(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	tenantUUID, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("Invalid tenant ID").WriteJSON(w)
		return
	}
	h.writeActiveRules(w, r, tenantUUID)
}

// SensorSuppressionRule is one rule in the active-rules list sensors read.
type SensorSuppressionRule struct {
	RuleID      string  `json:"rule_id,omitempty"`
	ToolName    string  `json:"tool_name,omitempty"`
	PathPattern string  `json:"path_pattern,omitempty"`
	AssetID     *string `json:"asset_id,omitempty"`
	ExpiresAt   *string `json:"expires_at,omitempty"`
}

// SensorSuppressionsResponse is the active-rules list: {"count": n, "rules": [...]}.
type SensorSuppressionsResponse struct {
	Count int                     `json:"count"`
	Rules []SensorSuppressionRule `json:"rules"`
}

func (h *SuppressionHandler) writeActiveRules(w http.ResponseWriter, r *http.Request, tenantID shared.ID) {
	rules, err := h.service.ListActiveRules(r.Context(), tenantID)
	if err == nil {
		// A person sees organization-wide rules and the rules bound to an asset
		// in their data scope, never another asset's id or path pattern.
		rules, err = h.service.VisibleRules(r.Context(), tenantID, rules)
	}
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	writeActiveRulesResponse(w, rules)
}

func writeActiveRulesResponse(w http.ResponseWriter, rules []*suppression.Rule) {
	response := make([]SensorSuppressionRule, len(rules))
	for i, rule := range rules {
		resp := SensorSuppressionRule{
			RuleID:      rule.RuleID(),
			ToolName:    rule.ToolName(),
			PathPattern: rule.PathPattern(),
		}
		if rule.AssetID() != nil {
			s := rule.AssetID().String()
			resp.AssetID = &s
		}
		if rule.ExpiresAt() != nil {
			s := rule.ExpiresAt().Format(time.RFC3339)
			resp.ExpiresAt = &s
		}
		response[i] = resp
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(SensorSuppressionsResponse{Count: len(response), Rules: response})
}

// handleServiceError converts service errors to HTTP responses.
func (h *SuppressionHandler) handleServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, suppression.ErrRuleAssetNotFound):
		apierror.NotFound("Asset").WriteJSON(w)
	case errors.Is(err, suppression.ErrRuleNotFound):
		apierror.NotFound("Suppression rule not found").WriteJSON(w)
	case errors.Is(err, suppression.ErrRuleNotPending):
		apierror.BadRequest("Rule is not in pending status").WriteJSON(w)
	case errors.Is(err, suppression.ErrRuleExpired):
		apierror.BadRequest("Rule has expired").WriteJSON(w)
	case errors.Is(err, suppression.ErrInvalidCriteria):
		apierror.BadRequest("Invalid suppression criteria").WriteJSON(w)
	case shared.IsValidation(err):
		apierror.BadRequest(err.Error()).WriteJSON(w)
	case errors.Is(err, shared.ErrForbidden):
		apierror.Forbidden(err.Error()).WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Suppression rule not found").WriteJSON(w)
	case errors.Is(err, shared.ErrConflict):
		// e.g. approving or rejecting a rule that is no longer pending
		apierror.Conflict(err.Error()).WriteJSON(w)
	default:
		h.logger.Error("suppression service error", "error", logger.SanitizeError(err))
		apierror.InternalServerError("Internal server error").WriteJSON(w)
	}
}

// auditPolicyRefusal records an approver the approval policy refused.
func (h *SuppressionHandler) auditPolicyRefusal(r *http.Request, ruleID, reason string) {
	if h.auditService == nil {
		return
	}
	actx := auditapp.AuditContext{
		TenantID:   middleware.GetTenantID(r.Context()),
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    getClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
	event := auditapp.NewDeniedEvent(auditdom.ActionSuppressionRuleApprovalRefused, auditdom.ResourceTypeSuppressionRule, ruleID, reason).
		WithMessage("Refused by the approval policy ("+reason+")").
		WithMetadata("reason", reason).
		WithSeverity(auditdom.SeverityMedium)
	if err := h.auditService.LogEvent(r.Context(), actx, event); err != nil {
		h.logger.Warn("failed to audit suppression approval refusal", "error", err)
	}
}

// MarkReviewedRequest is the optional body of POST /suppressions/{id}/reviewed:
// the rule's own requester gives a reason and a fresh authenticator code.
type MarkReviewedRequest struct {
	SelfApprovalReason string `json:"self_approval_reason"`
	TOTPCode           string `json:"totp_code"`
}

// auditReviewRefusal records a refused attempt to clear the review flag of
// one's own rule.
func (h *SuppressionHandler) auditReviewRefusal(r *http.Request, tenantID, userID, ruleID shared.ID, cause error) {
	if h.auditService == nil {
		return
	}
	actx := auditapp.AuditContext{
		TenantID: tenantID.String(), ActorID: userID.String(), ActorEmail: auditActorEmail(r.Context()),
		ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	}
	event := auditapp.NewDeniedEvent(auditdom.ActionSuppressionRuleReviewed, auditdom.ResourceTypeSuppressionRule, ruleID.String(), cause.Error()).
		WithSeverity(auditdom.SeverityHigh).
		WithMessage("Refused: the requester tried to clear the review flag of their own rule")
	if err := h.auditService.LogEvent(r.Context(), actx, event); err != nil {
		h.logger.Warn("failed to audit suppression review refusal", "error", err)
	}
}
