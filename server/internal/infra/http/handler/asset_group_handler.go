package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/asset"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// AssetGroupHandler handles asset group HTTP requests.
type AssetGroupHandler struct {
	configAuditor
	service      *asset.AssetGroupService
	validator    *validator.Validator
	logger       *logger.Logger
	auditService *auditapp.AuditService
	lastScans    AssetLastScanReader
}

// SetAuditService wires the audit log for rule changes that widen a group and
// for deletes.
func (h *AssetGroupHandler) SetAuditService(a *auditapp.AuditService) *AssetGroupHandler {
	h.auditService = a
	h.audit = a
	return h
}

// NewAssetGroupHandler creates a new asset group handler.
func NewAssetGroupHandler(svc *asset.AssetGroupService, v *validator.Validator, log *logger.Logger) *AssetGroupHandler {
	return &AssetGroupHandler{
		service:   svc,
		validator: v,
		logger:    log,
	}
}

// AssetGroupResponse represents an asset group in API responses.
type AssetGroupResponse struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Description     string   `json:"description,omitempty"`
	Environment     string   `json:"environment"`
	Criticality     string   `json:"criticality"`
	BusinessUnit    string   `json:"business_unit,omitempty"`
	BusinessUnitID  string   `json:"business_unit_id,omitempty"`
	Owner           string   `json:"owner,omitempty"`
	OwnerEmail      string   `json:"owner_email,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	AssetCount      int      `json:"asset_count"`
	DomainCount     int      `json:"domain_count"`
	WebsiteCount    int      `json:"website_count"`
	ServiceCount    int      `json:"service_count"`
	RepositoryCount int      `json:"repository_count"`
	CloudCount      int      `json:"cloud_count"`
	CredentialCount int      `json:"credential_count"`
	RiskScore       int      `json:"risk_score"`
	FindingCount    int      `json:"finding_count"`
	// The two parts of the open figure.
	WorkCount          int       `json:"work_count"`
	InformationalCount int       `json:"informational_count"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	// Rule is set when the group fills itself (a rule group).
	Rule *GroupRuleResponse `json:"rule,omitempty"`
}

// CreateAssetGroupRequest represents the request to create an asset group.
type CreateAssetGroupRequest struct {
	Name         string   `json:"name" validate:"required,min=1,max=255"`
	Description  string   `json:"description" validate:"max=1000"`
	Environment  string   `json:"environment" validate:"required,asset_group_environment"`
	Criticality  string   `json:"criticality" validate:"required,asset_group_criticality"`
	BusinessUnit string   `json:"business_unit" validate:"max=255"`
	Owner        string   `json:"owner" validate:"max=255"`
	OwnerEmail   string   `json:"owner_email" validate:"omitempty,email,max=255"`
	Tags         []string `json:"tags" validate:"max=20,dive,max=50"`
	AssetIDs     []string `json:"existing_asset_ids" validate:"max=1000,dive,uuid"`
	// Rule makes the group fill itself: a rule document (see PUT
	// /asset-groups/{id}/rule). The caller's data scope applies to what it
	// matches.
	Rule json.RawMessage `json:"rule,omitempty" swaggertype:"object"`
}

// UpdateAssetGroupRequest represents the request to update an asset group.
type UpdateAssetGroupRequest struct {
	Name         *string `json:"name" validate:"omitempty,min=1,max=255"`
	Description  *string `json:"description" validate:"omitempty,max=1000"`
	Environment  *string `json:"environment" validate:"omitempty,asset_group_environment"`
	Criticality  *string `json:"criticality" validate:"omitempty,asset_group_criticality"`
	BusinessUnit *string `json:"business_unit" validate:"omitempty,max=255"`
	Owner        *string `json:"owner" validate:"omitempty,max=255"`
	// NOTE: no `email` rule here — `omitempty` does not skip a non-nil *string
	// pointing at "" (it is only nil-aware), so keeping `email` rejected the
	// legitimate "clear the owner email" case with a 422. Format is validated in
	// the service layer, but only for non-empty values (empty = clear).
	OwnerEmail *string  `json:"owner_email" validate:"omitempty,max=255"`
	Tags       []string `json:"tags" validate:"omitempty,max=20,dive,max=50"`
}

// AddAssetsRequest represents the request to add assets to a group.
type AddAssetsRequest struct {
	AssetIDs []string `json:"asset_ids" validate:"required,min=1,max=1000,dive,uuid"`
}

// RemoveAssetsRequest represents the request to remove assets from a group.
type RemoveAssetsRequest struct {
	AssetIDs []string `json:"asset_ids" validate:"required,min=1,max=1000,dive,uuid"`
}

// BulkUpdateRequest represents bulk update request.
type BulkUpdateRequest struct {
	GroupIDs []string `json:"group_ids" validate:"required,min=1,max=1000,dive,uuid"`
	Update   struct {
		Environment *string `json:"environment" validate:"omitempty,asset_group_environment"`
		Criticality *string `json:"criticality" validate:"omitempty,asset_group_criticality"`
	} `json:"update"`
}

// maxBulkDeleteGroups caps one bulk delete: each id is a separate delete that
// leaves its own audit entry.
const maxBulkDeleteGroups = 100

// BulkDeleteRequest represents bulk delete request.
type BulkDeleteRequest struct {
	GroupIDs []string `json:"group_ids" validate:"required,min=1,max=100,dive,uuid"`
}

// AssetGroupStatsResponse represents stats response.
type AssetGroupStatsResponse struct {
	Total              int64            `json:"total"`
	ByEnvironment      map[string]int64 `json:"by_environment"`
	ByCriticality      map[string]int64 `json:"by_criticality"`
	TotalAssets        int64            `json:"total_assets"`
	TotalFindings      int64            `json:"total_findings"`
	WorkCount          int64            `json:"work_count"`
	InformationalCount int64            `json:"informational_count"`
	AverageRiskScore   float64          `json:"average_risk_score"`
	// FindingsAsOf is present when the finding counts lag behind: they do not
	// contain changes made after this time yet.
	FindingsAsOf *time.Time `json:"findings_as_of,omitempty"`
}

// GroupAssetResponse represents an asset in group context.
type GroupAssetResponse struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Type         string `json:"type"`
	Status       string `json:"status"`
	RiskScore    int    `json:"risk_score"`
	FindingCount int    `json:"finding_count"`
	LastSeen     string `json:"last_seen"`
	// LastScan is when a scan last reached the asset (see AssetResponse).
	LastScan *AssetLastScan `json:"last_scan,omitempty"`
	// Source says how the asset joined the group: rule, manual or paste.
	Source  string    `json:"source,omitempty" enums:"rule,manual,paste"`
	AddedAt time.Time `json:"added_at,omitzero"`
}

// businessUnitIDString renders the optional reconciled BU FK as a string,
// returning "" (omitted from JSON) when the group isn't linked to a BU.
func businessUnitIDString(id *shared.ID) string {
	if id == nil {
		return ""
	}
	return id.String()
}

func toAssetGroupResponse(g *assetgroup.AssetGroup) AssetGroupResponse {
	return AssetGroupResponse{
		ID:                 g.ID().String(),
		Name:               g.Name(),
		Description:        g.Description(),
		Environment:        g.Environment().String(),
		Criticality:        g.Criticality().String(),
		BusinessUnit:       g.BusinessUnit(),
		BusinessUnitID:     businessUnitIDString(g.BusinessUnitID()),
		Owner:              g.Owner(),
		OwnerEmail:         g.OwnerEmail(),
		Tags:               g.Tags(),
		AssetCount:         g.AssetCount(),
		DomainCount:        g.DomainCount(),
		WebsiteCount:       g.WebsiteCount(),
		ServiceCount:       g.ServiceCount(),
		RepositoryCount:    g.RepositoryCount(),
		CloudCount:         g.CloudCount(),
		CredentialCount:    g.CredentialCount(),
		RiskScore:          g.RiskScore(),
		FindingCount:       g.FindingCount(),
		WorkCount:          g.WorkCount(),
		InformationalCount: g.InformationalCount(),
		CreatedAt:          g.CreatedAt(),
		UpdatedAt:          g.UpdatedAt(),
	}
}

// NeverScannedResponse is how many assets no scan reached yet.
type NeverScannedResponse struct {
	// Counts is by the id of the asset group or business unit, over the
	// assets the caller may see. One without such an asset is left out.
	Counts map[string]int `json:"counts"`
}

func writeNeverScanned(w http.ResponseWriter, counts map[shared.ID]int) {
	resp := NeverScannedResponse{Counts: make(map[string]int, len(counts))}
	for id, n := range counts {
		resp.Counts[id.String()] = n
	}
	writeJSON(w, http.StatusOK, resp)
}

// GetNeverScanned handles GET /api/v1/asset-groups/never-scanned. It is a
// request of its own because it looks at every member: the list does not wait.
// @Summary      Count assets never scanned per group
// @Description  How many of each group's assets no scan reached yet, over the assets the caller may see. It tells a risk score of 0 that a scan found from one nobody looked at.
// @Tags         Asset Groups
// @Produce      json
// @Param        id  query  string  false  "Only this group"
// @Success      200  {object}  NeverScannedResponse
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/never-scanned [get]
func (h *AssetGroupHandler) GetNeverScanned(w http.ResponseWriter, r *http.Request) {
	var ids []shared.ID
	if raw := r.URL.Query().Get("id"); raw != "" {
		id, err := shared.IDFromString(raw)
		if err != nil {
			apierror.BadRequest("invalid group id").WriteJSON(w)
			return
		}
		ids = append(ids, id)
	}
	counts, err := h.service.NeverScanned(r.Context(), middleware.MustGetTenantID(r.Context()), ids...)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	writeNeverScanned(w, counts)
}

func toGroupAssetResponse(a *assetgroup.GroupAsset) GroupAssetResponse {
	return GroupAssetResponse{
		ID:           a.ID.String(),
		Name:         a.Name,
		Type:         a.Type,
		Status:       a.Status,
		RiskScore:    a.RiskScore,
		FindingCount: a.FindingCount,
		LastSeen:     a.LastSeen,
		Source:       a.Source,
		AddedAt:      a.AddedAt,
	}
}

func (h *AssetGroupHandler) handleValidationError(w http.ResponseWriter, err error) {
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

func (h *AssetGroupHandler) handleServiceError(w http.ResponseWriter, err error) {
	if writeStepUpError(w, err) {
		return
	}
	switch {
	case errors.Is(err, asset.ErrGroupUnitForbidden):
		// Only for a unit the caller sees, so the reason tells nothing new.
		apierror.Forbidden("The business unit of an asset group can be changed only by a person who may change priority rules").WriteJSON(w)
	case errors.Is(err, shared.ErrForbidden):
		apierror.SafeForbidden(err).WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Asset group").WriteJSON(w)
	case errors.Is(err, assetgroup.ErrGroupInUse):
		apierror.FromCode(apierror.CodeAssetGroupInUse).WriteJSON(w)
	default:
		apierror.WriteServiceError(w, h.logger, err, "")
	}
}

// List handles GET /api/v1/asset-groups
// @Summary      List asset groups
// @Description  Get a paginated list of asset groups for the current tenant
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Param        search         query     string  false  "Search by name"
// @Param        environments   query     string  false  "Filter by environments (comma-separated)"
// @Param        criticalities  query     string  false  "Filter by criticalities (comma-separated)"
// @Param        business_unit  query     string  false  "Filter by business unit"
// @Param        owner          query     string  false  "Filter by owner"
// @Param        tags           query     string  false  "Filter by tags (comma-separated)"
// @Param        has_findings   query     bool    false  "Filter groups with findings"
// @Param        min_risk_score query     int     false  "Minimum risk score"
// @Param        max_risk_score query     int     false  "Maximum risk score"
// @Param        sort           query     string  false  "Sort field (name, created_at, risk_score)"
// @Param        page           query     int     false  "Page number" default(1)
// @Param        per_page       query     int     false  "Items per page" default(20)
// @Success      200  {object}  ListResponse[AssetGroupResponse]
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups [get]
func (h *AssetGroupHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	query := r.URL.Query()

	paging, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	input := asset.ListAssetGroupsInput{
		TenantID:       tenantID,
		Search:         query.Get("search"),
		Environments:   parseQueryArray(query.Get("environments")),
		Criticalities:  parseQueryArray(query.Get("criticalities")),
		BusinessUnit:   query.Get("business_unit"),
		BusinessUnitID: query.Get("business_unit_id"),
		Owner:          query.Get("owner"),
		Tags:           parseQueryArray(query.Get("tags")),
		HasFindings:    parseQueryBoolPtr(query.Get("has_findings")),
		MinRiskScore:   parseQueryIntPtr(query.Get("min_risk_score")),
		MaxRiskScore:   parseQueryIntPtr(query.Get("max_risk_score")),
		Sort:           query.Get("sort"),
		Page:           paging.Page,
		PerPage:        paging.PerPage,
	}

	if err := h.validator.Validate(input); err != nil {
		h.handleValidationError(w, err)
		return
	}

	result, err := h.service.ListAssetGroups(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	groups := make([]AssetGroupResponse, len(result.Groups))
	ids := make([]shared.ID, len(result.Groups))
	for i, g := range result.Groups {
		groups[i] = toAssetGroupResponse(g)
		ids[i] = g.ID()
	}
	rules := h.service.RuleSummaries(r.Context(), middleware.MustGetTenantID(r.Context()), ids)
	for i := range groups {
		groups[i].Rule = toGroupRuleResponse(rules[ids[i]])
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(ListResponse[AssetGroupResponse]{
		Data:       groups,
		Total:      result.Total,
		Page:       result.Page,
		PerPage:    input.PerPage,
		TotalPages: result.Pages,
	})
}

// Get handles GET /api/v1/asset-groups/{id}
// @Summary      Get asset group
// @Description  Get a single asset group by ID
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Asset Group ID"
// @Success      200  {object}  AssetGroupResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/{id} [get]
func (h *AssetGroupHandler) Get(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := shared.IDFromString(idStr)
	if err != nil {
		apierror.BadRequest("Invalid group ID").WriteJSON(w)
		return
	}

	group, err := h.service.GetAssetGroup(r.Context(), middleware.MustGetTenantID(r.Context()), id)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(h.groupResponse(r, group))
}

// Create handles POST /api/v1/asset-groups
// @Summary      Create asset group
// @Description  Create a new asset group
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Param        body  body      CreateAssetGroupRequest  true  "Asset group data"
// @Success      201   {object}  AssetGroupResponse
// @Failure      400   {object}  apierror.Error
// @Failure      409   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups [post]
func (h *AssetGroupHandler) Create(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	var req CreateAssetGroupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := asset.CreateAssetGroupInput{
		TenantID:     tenantID,
		Name:         req.Name,
		Description:  req.Description,
		Environment:  req.Environment,
		Criticality:  req.Criticality,
		BusinessUnit: req.BusinessUnit,
		Owner:        req.Owner,
		OwnerEmail:   req.OwnerEmail,
		Tags:         req.Tags,
		AssetIDs:     req.AssetIDs,
		Rule:         req.Rule,

		CanChangeContext: canChangeBusinessContext(r),
	}

	group, err := h.service.CreateAssetGroup(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	created := "Asset group created"
	if rule := bytes.TrimSpace(req.Rule); len(rule) > 0 && !bytes.Equal(rule, jsonNullLiteral) {
		created = "Asset group created with a rule that fills it"
	}
	h.recordChange(r, h.logger, auditdom.ActionAssetGroupCreated, auditdom.ResourceTypeAssetGroup,
		group.ID().String(), group.Name(), nil, asset.AssetGroupAuditViewOf(group),
		auditdom.SeverityForAction(auditdom.ActionAssetGroupCreated), created)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(h.groupResponse(r, group))
}

// Update handles PATCH /api/v1/asset-groups/{id}
// @Summary      Update asset group
// @Description  Update an existing asset group
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Param        id    path      string                   true  "Asset Group ID"
// @Param        body  body      UpdateAssetGroupRequest  true  "Update data"
// @Success      200   {object}  AssetGroupResponse
// @Failure      400   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/{id} [put]
func (h *AssetGroupHandler) Update(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := shared.IDFromString(idStr)
	if err != nil {
		apierror.BadRequest("Invalid group ID").WriteJSON(w)
		return
	}

	var req UpdateAssetGroupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := asset.UpdateAssetGroupInput{
		Name:         req.Name,
		Description:  req.Description,
		Environment:  req.Environment,
		Criticality:  req.Criticality,
		BusinessUnit: req.BusinessUnit,
		Owner:        req.Owner,
		OwnerEmail:   req.OwnerEmail,
		Tags:         req.Tags,

		CanChangeContext: canChangeBusinessContext(r),
	}

	group, change, err := h.service.UpdateAssetGroupWithBefore(r.Context(), middleware.MustGetTenantID(r.Context()), id, input)
	if change != nil {
		h.recordUpdated(r, *change, "Asset group changed")
	}
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(h.groupResponse(r, group))
}

// recordUpdated writes the audit entry of one changed group.
func (h *AssetGroupHandler) recordUpdated(r *http.Request, c asset.ChangedGroup, message string) {
	h.recordChange(r, h.logger, auditdom.ActionAssetGroupUpdated, auditdom.ResourceTypeAssetGroup,
		c.ID, c.Name, c.Before, c.After, auditdom.SeverityForAction(auditdom.ActionAssetGroupUpdated), message)
}

// maxAuditedMembers bounds the asset ids one entry lists; the count is the
// number asked for.
const maxAuditedMembers = 50

// recordMembers writes the audit entry of a change of a group's members.
func (h *AssetGroupHandler) recordMembers(r *http.Request, id shared.ID, message string, requested int, ids []string) {
	event := auditapp.NewSuccessEvent(auditdom.ActionAssetGroupUpdated, auditdom.ResourceTypeAssetGroup, id.String()).
		WithSeverity(auditdom.SeverityForAction(auditdom.ActionAssetGroupUpdated)).
		WithMessage(message).
		WithMetadata("requested", requested)
	if len(ids) > 0 {
		event = event.WithMetadata("asset_ids", ids[:min(len(ids), maxAuditedMembers)])
	}
	recordConfigAudit(r.Context(), h.audit, h.logger, configAuditContext(r), event)
}

// Delete handles DELETE /api/v1/asset-groups/{id}
// @Summary      Delete asset group
// @Description  Delete an asset group
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Asset Group ID"
// @Success      204  "No Content"
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/{id} [delete]
func (h *AssetGroupHandler) Delete(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := shared.IDFromString(idStr)
	if err != nil {
		apierror.BadRequest("Invalid group ID").WriteJSON(w)
		return
	}

	name, err := h.service.DeleteAssetGroup(r.Context(), middleware.MustGetTenantID(r.Context()), id, canChangeBusinessContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.recordDeleted(r, h.logger, auditdom.ActionAssetGroupDeleted, auditdom.ResourceTypeAssetGroup,
		id.String(), name, "Asset group deleted")

	w.WriteHeader(http.StatusNoContent)
}

// GetStats handles GET /api/v1/asset-groups/stats
// @Summary      Get asset group statistics
// @Description  Get aggregated statistics for asset groups
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Success      200  {object}  AssetGroupStatsResponse
// @Failure      401  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/stats [get]
func (h *AssetGroupHandler) GetStats(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	stats, err := h.service.GetAssetGroupStats(r.Context(), tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	byEnv := make(map[string]int64)
	for env, count := range stats.ByEnvironment {
		byEnv[env.String()] = count
	}

	byCrit := make(map[string]int64)
	for crit, count := range stats.ByCriticality {
		byCrit[crit.String()] = count
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(AssetGroupStatsResponse{
		Total:              stats.Total,
		ByEnvironment:      byEnv,
		ByCriticality:      byCrit,
		TotalAssets:        stats.TotalAssets,
		TotalFindings:      stats.TotalFindings,
		WorkCount:          stats.WorkCount,
		InformationalCount: stats.InformationalCount,
		AverageRiskScore:   stats.AverageRiskScore,
		FindingsAsOf:       stats.FindingsAsOf,
	})
}

// AssetGroupBreakdownResponse is the make-up of a group over all its members.
type AssetGroupBreakdownResponse struct {
	AssetsByType       map[string]int64 `json:"assets_by_type"`
	FindingsBySeverity map[string]int64 `json:"findings_by_severity"`
}

// GetBreakdown handles GET /api/v1/asset-groups/{id}/breakdown
// @Summary      Counts over all assets of a group
// @Description  Counts all member assets by type and their open findings by severity, over what the caller may see
// @Tags         Asset Groups
// @Produce      json
// @Param        id   path      string  true  "Asset Group ID"
// @Success      200  {object}  AssetGroupBreakdownResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/{id}/breakdown [get]
func (h *AssetGroupHandler) GetBreakdown(w http.ResponseWriter, r *http.Request) {
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.BadRequest("Invalid group ID").WriteJSON(w)
		return
	}

	b, err := h.service.GetGroupBreakdown(r.Context(), middleware.MustGetTenantID(r.Context()), id)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(AssetGroupBreakdownResponse{
		AssetsByType:       b.AssetsByType,
		FindingsBySeverity: b.FindingsBySeverity,
	})
}

// GetAssets handles GET /api/v1/asset-groups/{id}/assets
// @Summary      Get assets in group
// @Description  Get a paginated list of assets belonging to the group
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Param        id        path      string  true   "Asset Group ID"
// @Param        page      query     int     false  "Page number" default(1)
// @Param        per_page  query     int     false  "Items per page" default(20)
// @Success      200  {object}  ListResponse[GroupAssetResponse]
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/{id}/assets [get]
func (h *AssetGroupHandler) GetAssets(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := shared.IDFromString(idStr)
	if err != nil {
		apierror.BadRequest("Invalid group ID").WriteJSON(w)
		return
	}

	paging, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	page, perPage := paging.Page, paging.PerPage

	result, err := h.service.GetGroupAssets(r.Context(), middleware.MustGetTenantID(r.Context()), id, page, perPage)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	assets := make([]GroupAssetResponse, len(result.Data))
	for i, a := range result.Data {
		assets[i] = toGroupAssetResponse(a)
	}
	assetIDs := make([]string, len(assets))
	for i := range assets {
		assetIDs[i] = assets[i].ID
	}
	scans := readLastScans(r.Context(), h.lastScans, middleware.MustGetTenantID(r.Context()), assetIDs, h.logger.Warn)
	for i := range assets {
		assets[i].LastScan = scans[assets[i].ID]
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(ListResponse[GroupAssetResponse]{
		Data:       assets,
		Total:      result.Total,
		Page:       result.Page,
		PerPage:    perPage,
		TotalPages: result.TotalPages,
	})
}

// GroupFindingResponse represents a finding in group context.
type GroupFindingResponse struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Severity     string `json:"severity"`
	Status       string `json:"status"`
	AssetID      string `json:"asset_id"`
	AssetName    string `json:"asset_name"`
	AssetType    string `json:"asset_type"`
	DiscoveredAt string `json:"discovered_at"`
}

// GetFindings handles GET /api/v1/asset-groups/{id}/findings
// @Summary      Get findings in group
// @Description  Get a paginated list of findings from assets in the group
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Param        id        path      string  true   "Asset Group ID"
// @Param        page      query     int     false  "Page number" default(1)
// @Param        per_page  query     int     false  "Items per page" default(20)
// @Success      200  {object}  ListResponse[GroupFindingResponse]
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/{id}/findings [get]
func (h *AssetGroupHandler) GetFindings(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := shared.IDFromString(idStr)
	if err != nil {
		apierror.BadRequest("Invalid group ID").WriteJSON(w)
		return
	}

	paging, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	page, perPage := paging.Page, paging.PerPage

	result, err := h.service.GetGroupFindings(r.Context(), middleware.MustGetTenantID(r.Context()), id, page, perPage)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	findings := make([]GroupFindingResponse, len(result.Data))
	for i, f := range result.Data {
		findings[i] = GroupFindingResponse{
			ID:           f.ID.String(),
			Title:        f.Title,
			Severity:     f.Severity,
			Status:       f.Status,
			AssetID:      f.AssetID.String(),
			AssetName:    f.AssetName,
			AssetType:    f.AssetType,
			DiscoveredAt: f.DiscoveredAt,
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(ListResponse[GroupFindingResponse]{
		Data:       findings,
		Total:      result.Total,
		Page:       result.Page,
		PerPage:    perPage,
		TotalPages: result.TotalPages,
	})
}

// AddAssets handles POST /api/v1/asset-groups/{id}/assets
// @Summary      Add assets to group
// @Description  Add one or more assets to an asset group
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Param        id    path      string            true  "Asset Group ID"
// @Param        body  body      AddAssetsRequest  true  "Asset IDs to add"
// @Success      200   {object}  AssetGroupResponse
// @Failure      400   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/{id}/assets [post]
func (h *AssetGroupHandler) AddAssets(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := shared.IDFromString(idStr)
	if err != nil {
		apierror.BadRequest("Invalid group ID").WriteJSON(w)
		return
	}

	var req AddAssetsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	if err := h.service.AddAssetsToGroup(r.Context(), middleware.MustGetTenantID(r.Context()), id, req.AssetIDs); err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.recordMembers(r, id, "Assets added to the asset group", len(req.AssetIDs), req.AssetIDs)

	// Return updated group
	group, err := h.service.GetAssetGroup(r.Context(), middleware.MustGetTenantID(r.Context()), id)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toAssetGroupResponse(group))
}

// RemoveAssets handles POST /api/v1/asset-groups/{id}/assets/remove
// @Summary      Remove assets from group
// @Description  Remove one or more assets from an asset group
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Param        id    path      string               true  "Asset Group ID"
// @Param        body  body      RemoveAssetsRequest  true  "Asset IDs to remove"
// @Success      200   {object}  AssetGroupResponse
// @Failure      400   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/{id}/assets [delete]
func (h *AssetGroupHandler) RemoveAssets(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := shared.IDFromString(idStr)
	if err != nil {
		apierror.BadRequest("Invalid group ID").WriteJSON(w)
		return
	}

	var req RemoveAssetsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	if err := h.service.RemoveAssetsFromGroup(r.Context(), middleware.MustGetTenantID(r.Context()), id, req.AssetIDs); err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.recordMembers(r, id, "Assets taken out of the asset group", len(req.AssetIDs), req.AssetIDs)

	// Return updated group
	group, err := h.service.GetAssetGroup(r.Context(), middleware.MustGetTenantID(r.Context()), id)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(toAssetGroupResponse(group))
}

// BulkUpdate handles PATCH /api/v1/asset-groups/bulk
// @Summary      Bulk update asset groups
// @Description  Update multiple asset groups at once
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Param        body  body      BulkUpdateRequest  true  "Bulk update data"
// @Success      200   {object}  map[string]interface{}
// @Failure      400   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/bulk [patch]
func (h *AssetGroupHandler) BulkUpdate(w http.ResponseWriter, r *http.Request) {
	var req BulkUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := asset.BulkUpdateInput{
		GroupIDs:    req.GroupIDs,
		Environment: req.Update.Environment,
		Criticality: req.Update.Criticality,
	}

	res := h.service.BulkUpdateAssetGroups(r.Context(), middleware.MustGetTenantID(r.Context()), input)
	for _, c := range res.Changed {
		h.recordUpdated(r, c, "Asset group changed (bulk)")
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"updated": res.Succeeded,
		"failed":  res.Failed,
		"errors":  res.Errors,
		"total":   len(req.GroupIDs),
	})
}

// BulkDelete handles POST /api/v1/asset-groups/bulk/delete
// @Summary      Bulk delete asset groups
// @Description  Delete multiple asset groups at once
// @Tags         Asset Groups
// @Accept       json
// @Produce      json
// @Param        body  body      BulkDeleteRequest  true  "Bulk delete data"
// @Success      200   {object}  map[string]interface{}
// @Failure      400   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /asset-groups/bulk [delete]
func (h *AssetGroupHandler) BulkDelete(w http.ResponseWriter, r *http.Request) {
	var req BulkDeleteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if len(req.GroupIDs) > maxBulkDeleteGroups {
		apierror.BadRequest(fmt.Sprintf("At most %d asset groups can be deleted at once", maxBulkDeleteGroups)).WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	res := h.service.BulkDeleteAssetGroups(r.Context(), middleware.MustGetTenantID(r.Context()), req.GroupIDs, canChangeBusinessContext(r))
	for _, g := range res.Deleted {
		h.recordDeleted(r, h.logger, auditdom.ActionAssetGroupDeleted, auditdom.ResourceTypeAssetGroup,
			g.ID, g.Name, "Asset group deleted (bulk)")
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"deleted": res.Succeeded,
		"failed":  res.Failed,
		"errors":  res.Errors,
		"total":   len(req.GroupIDs),
	})
}
