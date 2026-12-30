package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/businessservice"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// BusinessServiceHandler handles business service CRUD endpoints.
// A business service represents a business capability (Payment Processing,
// Customer Login) that spans multiple assets and is distinct from a
// business unit (which is an organizational grouping). The SQL lives in the
// repository; the handler validates, applies the data scope, maps errors and
// audits.
type BusinessServiceHandler struct {
	configAuditor
	repo      businessservice.Repository
	dataScope *datascope.Enforcer
	logger    *logger.Logger
}

// WithDataScope applies the caller's data scope (Layer 2) to the service's
// asset links: the list shows only in-scope assets, and linking or unlinking
// an out-of-scope asset answers 404 (a link changes the asset's effective
// criticality). Nil leaves them tenant-wide.
func (h *BusinessServiceHandler) WithDataScope(e *datascope.Enforcer) *BusinessServiceHandler {
	h.dataScope = e
	return h
}

// NewBusinessServiceHandler creates a new BusinessServiceHandler.
func NewBusinessServiceHandler(repo businessservice.Repository, log *logger.Logger) *BusinessServiceHandler {
	return &BusinessServiceHandler{repo: repo, logger: log}
}

// businessServiceNotFound is the 404 of an unknown, malformed or hidden
// service id.
const businessServiceNotFound = "business service"

// tenant is the caller's tenant (500, written, when it does not parse).
func (h *BusinessServiceHandler) tenant(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	tid, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.InternalServerError("internal error").WriteJSON(w)
		return shared.ID{}, false
	}
	return tid, true
}

// serviceID is the service id in the path; a malformed one answers 404
// (written), as an unknown one does.
func serviceID(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound(businessServiceNotFound).WriteJSON(w)
		return shared.ID{}, false
	}
	return id, true
}

// assetInScope reports whether the request's caller may see the asset.
func (h *BusinessServiceHandler) assetInScope(r *http.Request, tenantID, assetID shared.ID) bool {
	if h.dataScope == nil {
		return true
	}
	return h.dataScope.AssertAsset(r.Context(), tenantID, assetID) == nil
}

// requireActOnLinks refuses (403, written) a change to a service that links
// assets outside the caller's data scope: the service's criticality raises
// that of every linked asset (owner decision A8).
func (h *BusinessServiceHandler) requireActOnLinks(w http.ResponseWriter, r *http.Request, tenantID, id shared.ID) bool {
	if h.dataScope == nil {
		return true
	}
	if !h.requireWritable(w, r, tenantID, id) {
		return false
	}
	ids, err := h.repo.LinkedAssetIDs(r.Context(), tenantID, id)
	if err != nil {
		// The check below passes on a link it does not know of.
		apierror.WriteServiceError(w, h.logger, err, businessServiceNotFound)
		return false
	}
	switch err := h.dataScope.RequireActOnAssets(r.Context(), tenantID, ids); {
	case err == nil:
		return true
	case errors.Is(err, datascope.ErrActOutOfScope):
		apierror.Forbidden("this service links assets outside your data scope").WriteJSON(w)
	default:
		h.logger.Error("business service scope check", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
	}
	return false
}

// requireWritable answers 404 (written) unless the service is in the tenant
// and the caller may change it: an unrestricted caller any service, a
// restricted one a service visible to them or one with no linked asset (a
// service they just created). A service they cannot see answers as an
// unknown id does, never 403, so a write cannot probe for it.
func (h *BusinessServiceHandler) requireWritable(w http.ResponseWriter, r *http.Request, tenantID, id shared.ID) bool {
	scope, err := h.readerScope(r.Context(), tenantID)
	if err != nil {
		h.logger.Error("business service write scope", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return false
	}
	return h.requireVisible(w, r, tenantID, id, scope, true)
}

// requireVisible answers 404 (written) unless the repository finds the
// service visible, and 500 when that cannot be read.
func (h *BusinessServiceHandler) requireVisible(w http.ResponseWriter, r *http.Request, tenantID, id shared.ID, scope *shared.DataScope, orUnlinked bool) bool {
	ok, err := h.repo.VisibleExists(r.Context(), tenantID, id, scope, orUnlinked)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, businessServiceNotFound)
		return false
	}
	if !ok {
		apierror.NotFound(businessServiceNotFound).WriteJSON(w)
		return false
	}
	return true
}

// readerScope returns the caller's data scope in tenantID (nil when the
// caller is unrestricted or no enforcer is wired).
func (h *BusinessServiceHandler) readerScope(ctx context.Context, tenantID shared.ID) (*shared.DataScope, error) {
	if h.dataScope == nil {
		return nil, nil
	}
	return h.dataScope.Resolve(ctx, tenantID)
}

// presentService is the API shape of a stored service for the caller: a
// restricted reader never gets the owner email (personal data).
func presentService(rec businessservice.Record, scope *shared.DataScope) BusinessServiceResponse {
	bs := BusinessServiceResponse{
		ID: rec.ID, Name: rec.Name, Description: rec.Description, Criticality: rec.Criticality,
		ComplianceScope: rec.ComplianceScope, HandlesPII: rec.HandlesPII, HandlesPHI: rec.HandlesPHI,
		HandlesFinancial: rec.HandlesFinancial, AvailabilityTarget: rec.AvailabilityTarget,
		RPOMinutes: rec.RPOMinutes, RTOMinutes: rec.RTOMinutes, OwnerName: rec.OwnerName,
		OwnerEmail: rec.OwnerEmail, CreatedAt: rec.CreatedAt, UpdatedAt: rec.UpdatedAt,
		AssetCount: rec.AssetCount,
	}
	if scope.Restricted() {
		bs.OwnerEmail = ""
	}
	return bs
}

// List lists business services for the tenant.
func (h *BusinessServiceHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	page, ok := listPage(w, r, 20)
	if !ok {
		return
	}

	scope, err := h.readerScope(r.Context(), tenantID)
	if err != nil {
		h.logger.Error("business service list scope", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	// The list and its total hold only the services the reader sees.
	records, total, err := h.repo.List(r.Context(), tenantID, scope, page.Limit(), page.Offset())
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, businessServiceNotFound)
		return
	}
	items := make([]BusinessServiceResponse, 0, len(records))
	for _, rec := range records {
		items = append(items, presentService(rec, scope))
	}
	writeJSON(w, http.StatusOK, pagination.NewResult(items, total, page))
}

// Get retrieves a single business service.
func (h *BusinessServiceHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := serviceID(w, r)
	if !ok {
		return
	}

	scope, err := h.readerScope(r.Context(), tenantID)
	if err != nil {
		h.logger.Error("business service get scope", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	// A service the reader cannot see answers 404, as an unknown id does.
	rec, err := h.repo.Get(r.Context(), tenantID, id, scope)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, businessServiceNotFound)
		return
	}
	writeJSON(w, http.StatusOK, presentService(rec, scope))
}

// Create creates a new business service.
func (h *BusinessServiceHandler) Create(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}

	var req CreateBusinessServiceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if req.Name == "" {
		apierror.BadRequest("name is required").WriteJSON(w)
		return
	}

	rec, err := h.repo.Create(r.Context(), tenantID, req.input())
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, businessServiceNotFound)
		return
	}
	// An unknown scope hides the owner e-mail, as a restricted one does.
	scope, err := h.readerScope(r.Context(), tenantID)
	if err != nil {
		scope = &shared.DataScope{TenantID: tenantID}
	}
	bs := presentService(rec, scope)
	h.recordChange(r, h.logger, auditdom.ActionBusinessServiceCreated, auditdom.ResourceTypeBusinessService,
		bs.ID, bs.Name, nil, serviceAuditViewOf(rec), auditdom.SeverityLow, "Business service created")

	writeJSON(w, http.StatusCreated, bs)
}

// Update updates an existing business service.
func (h *BusinessServiceHandler) Update(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}

	var req CreateBusinessServiceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if req.Name == "" {
		apierror.BadRequest("name is required").WriteJSON(w)
		return
	}
	id, ok := serviceID(w, r)
	if !ok {
		return
	}
	if !h.requireActOnLinks(w, r, tenantID, id) {
		return
	}
	stored, err := h.repo.Get(r.Context(), tenantID, id, nil)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, businessServiceNotFound)
		return
	}
	before := serviceAuditViewOf(stored)
	// Criticality reaches every linked asset: changing it needs the
	// permission that changes priority inputs, and lowering it a reason.
	if err := assetapp.CheckContextChange(canChangeBusinessContext(r), before.Criticality, req.Criticality, req.Reason); err != nil {
		writeContextChangeError(w, h.logger, err)
		return
	}
	scope, err := h.readerScope(r.Context(), tenantID)
	if err != nil {
		h.logger.Error("business service update scope", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	// The owner email is hidden from a restricted caller, so their edit
	// form never holds it: the stored value is kept. The update applies
	// only while the criticality is the one the decision above was made
	// on: a concurrent change makes it miss (409) instead of bypassing it.
	rec, err := h.repo.Update(r.Context(), tenantID, id, businessservice.UpdateInput{
		Input:             req.input(),
		KeepOwnerEmail:    scope.Restricted(),
		ExpectCriticality: before.Criticality,
	}, scope)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, businessServiceNotFound)
		return
	}
	h.recordContextChange(r, auditdom.ActionBusinessServiceUpdated, auditdom.ResourceTypeBusinessService,
		rec.ID, rec.Name, before, serviceAuditViewOf(rec), before.Criticality, rec.Criticality, req.Reason,
		"Business service updated")

	writeJSON(w, http.StatusOK, presentService(rec, scope))
}

// Delete deletes a business service.
func (h *BusinessServiceHandler) Delete(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := serviceID(w, r)
	if !ok {
		return
	}
	if !h.requireActOnLinks(w, r, tenantID, id) {
		return
	}

	// The repository returns the stored name of the row this tenant owned.
	name, err := h.repo.Delete(r.Context(), tenantID, id)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, businessServiceNotFound)
		return
	}
	h.recordDeleted(r, h.logger, auditdom.ActionBusinessServiceDeleted, auditdom.ResourceTypeBusinessService,
		id.String(), name, "Business service deleted")
	w.WriteHeader(http.StatusNoContent)
}

// LinkAsset links an asset to a business service.
// Validates both the service and the asset belong to the tenant.
func (h *BusinessServiceHandler) LinkAsset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AssetID        string `json:"asset_id"`
		DependencyType string `json:"dependency_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if req.AssetID == "" {
		apierror.BadRequest("asset_id is required").WriteJSON(w)
		return
	}
	// Mirrors the business_service_assets.dependency_type CHECK; empty means
	// the column default (runs_on).
	switch req.DependencyType {
	case "", "runs_on", "depends_on", "stores_data_in", "authenticates_via", "monitors":
	default:
		apierror.BadRequest("dependency_type must be one of: runs_on, depends_on, stores_data_in, authenticates_via, monitors").WriteJSON(w)
		return
	}
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := serviceID(w, r)
	if !ok {
		return
	}

	// Verify the service belongs to the tenant and the caller may change it.
	if !h.requireWritable(w, r, tenantID, id) {
		return
	}

	// Verify asset belongs to the same tenant before linking.
	assetID, err := shared.IDFromString(req.AssetID)
	if err != nil {
		apierror.NotFound("asset not found").WriteJSON(w)
		return
	}
	exists, err := h.repo.AssetExists(r.Context(), tenantID, assetID)
	if err != nil || !exists || !h.assetInScope(r, tenantID, assetID) {
		apierror.NotFound("asset not found").WriteJSON(w)
		return
	}

	// The repository reads the service and the asset on the tenant again in
	// the write itself.
	if err := h.repo.LinkAsset(r.Context(), tenantID, id, assetID, req.DependencyType); err != nil {
		apierror.WriteServiceError(w, h.logger, err, businessServiceNotFound)
		return
	}
	h.recordAssetLink(r, auditdom.ActionBusinessServiceAssetLinked, auditdom.ResourceTypeBusinessService, id.String(),
		assetID.String(), "Asset linked to business service")

	w.WriteHeader(http.StatusNoContent)
}

// UnlinkAsset removes an asset-service link.
func (h *BusinessServiceHandler) UnlinkAsset(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := serviceID(w, r)
	if !ok {
		return
	}

	// Verify the service belongs to the tenant and the caller may change it
	// before any mutation.
	if !h.requireWritable(w, r, tenantID, id) {
		return
	}
	assetID, err := shared.IDFromString(chi.URLParam(r, "assetId"))
	if err != nil || !h.assetInScope(r, tenantID, assetID) {
		apierror.NotFound("link not found").WriteJSON(w)
		return
	}

	if err := h.repo.UnlinkAsset(r.Context(), tenantID, id, assetID); err != nil {
		apierror.WriteServiceError(w, h.logger, err, "link")
		return
	}
	h.recordAssetLink(r, auditdom.ActionBusinessServiceAssetUnlinked, auditdom.ResourceTypeBusinessService, id.String(),
		assetID.String(), "Asset unlinked from business service")
	w.WriteHeader(http.StatusNoContent)
}

// ListAssets lists assets linked to a business service.
func (h *BusinessServiceHandler) ListAssets(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := serviceID(w, r)
	if !ok {
		return
	}

	// Verify the service belongs to the tenant and is visible to the reader.
	scope, err := h.readerScope(r.Context(), tenantID)
	if err != nil {
		h.logger.Error("business service list assets scope", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	if !h.requireVisible(w, r, tenantID, id, scope, false) {
		return
	}

	links, err := h.repo.ListAssets(r.Context(), tenantID, id, maxBusinessServiceAssets)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, businessServiceNotFound)
		return
	}
	items := make([]BusinessServiceAssetLink, 0, len(links))
	for _, l := range links {
		items = append(items, BusinessServiceAssetLink{
			AssetID: l.AssetID, AssetName: l.AssetName, AssetType: l.AssetType,
			DependencyType: l.DependencyType, CreatedAt: l.CreatedAt,
		})
	}

	items, err = filterLinksInScope(r, h.dataScope, tenantID.String(), items, func(l BusinessServiceAssetLink) string { return l.AssetID })
	if err != nil {
		h.logger.Error("business service asset scope", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

// maxBusinessServiceAssets bounds the assets one business service lists.
const maxBusinessServiceAssets = 1000

// ─── Request/Response Types ───

// CreateBusinessServiceRequest is the request body for create/update.
type CreateBusinessServiceRequest struct {
	Name               string   `json:"name"`
	Description        string   `json:"description"`
	Criticality        string   `json:"criticality"`
	ComplianceScope    []string `json:"compliance_scope"`
	HandlesPII         *bool    `json:"handles_pii"`
	HandlesPHI         *bool    `json:"handles_phi"`
	HandlesFinancial   *bool    `json:"handles_financial"`
	AvailabilityTarget *float64 `json:"availability_target"`
	RPOMinutes         *int     `json:"rpo_minutes"`
	RTOMinutes         *int     `json:"rto_minutes"`
	OwnerName          string   `json:"owner_name"`
	OwnerEmail         string   `json:"owner_email"`
	// Reason is required when an update lowers the criticality; it is kept
	// in the audit log.
	Reason string `json:"reason,omitempty"`
}

// input is what the request writes.
func (req CreateBusinessServiceRequest) input() businessservice.Input {
	return businessservice.Input{
		Name: req.Name, Description: req.Description, Criticality: req.Criticality,
		ComplianceScope: req.ComplianceScope, HandlesPII: req.HandlesPII, HandlesPHI: req.HandlesPHI,
		HandlesFinancial: req.HandlesFinancial, AvailabilityTarget: req.AvailabilityTarget,
		RPOMinutes: req.RPOMinutes, RTOMinutes: req.RTOMinutes,
		OwnerName: req.OwnerName, OwnerEmail: req.OwnerEmail,
	}
}

// businessServiceAuditView is what the audit log records of a service
// before and after a change (never the owner e-mail).
type businessServiceAuditView struct {
	Name               string   `json:"name"`
	Description        string   `json:"description"`
	Criticality        string   `json:"criticality"`
	ComplianceScope    []string `json:"compliance_scope"`
	HandlesPII         bool     `json:"handles_pii"`
	HandlesPHI         bool     `json:"handles_phi"`
	HandlesFinancial   bool     `json:"handles_financial"`
	AvailabilityTarget float64  `json:"availability_target"`
	RPOMinutes         int      `json:"rpo_minutes"`
	RTOMinutes         int      `json:"rto_minutes"`
	OwnerName          string   `json:"owner_name"`
}

func serviceAuditViewOf(bs businessservice.Record) businessServiceAuditView {
	return businessServiceAuditView{
		Name: bs.Name, Description: bs.Description, Criticality: bs.Criticality,
		ComplianceScope: bs.ComplianceScope, HandlesPII: bs.HandlesPII, HandlesPHI: bs.HandlesPHI,
		HandlesFinancial: bs.HandlesFinancial, AvailabilityTarget: bs.AvailabilityTarget,
		RPOMinutes: bs.RPOMinutes, RTOMinutes: bs.RTOMinutes, OwnerName: bs.OwnerName,
	}
}

// writeContextChangeError answers a refused business-context change: 403
// without the permission, 400 without a reason, each with the service's
// own sentence.
func writeContextChangeError(w http.ResponseWriter, log *logger.Logger, err error) {
	apierror.WriteServiceError(w, log, err, "business service")
}

// BusinessServiceResponse is the JSON response for a business service.
type BusinessServiceResponse struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Description        string    `json:"description"`
	Criticality        string    `json:"criticality"`
	ComplianceScope    []string  `json:"compliance_scope"`
	HandlesPII         bool      `json:"handles_pii"`
	HandlesPHI         bool      `json:"handles_phi"`
	HandlesFinancial   bool      `json:"handles_financial"`
	AvailabilityTarget float64   `json:"availability_target,omitempty"`
	RPOMinutes         int       `json:"rpo_minutes,omitempty"`
	RTOMinutes         int       `json:"rto_minutes,omitempty"`
	OwnerName          string    `json:"owner_name,omitempty"`
	OwnerEmail         string    `json:"owner_email,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
	// AssetCount is the number of distinct assets linked to the service.
	AssetCount int `json:"asset_count"`
}

// BusinessServiceAssetLink is the JSON response describing an asset link.
type BusinessServiceAssetLink struct {
	AssetID        string    `json:"asset_id"`
	AssetName      string    `json:"asset_name"`
	AssetType      string    `json:"asset_type"`
	DependencyType string    `json:"dependency_type"`
	CreatedAt      time.Time `json:"created_at"`
}
