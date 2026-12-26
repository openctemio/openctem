package handler

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/businessunit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// BusinessUnitHandler handles business unit endpoints.
type BusinessUnitHandler struct {
	configAuditor
	service *asset.BusinessUnitService
	logger  *logger.Logger
}

// NewBusinessUnitHandler creates a new handler.
func NewBusinessUnitHandler(svc *asset.BusinessUnitService, log *logger.Logger) *BusinessUnitHandler {
	return &BusinessUnitHandler{service: svc, logger: log}
}

// List lists business units.
func (h *BusinessUnitHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	page, ok := listPage(w, r, 20)
	if !ok {
		return
	}

	filter := businessunit.Filter{}
	if q := r.URL.Query().Get("search"); q != "" {
		filter.Search = &q
	}

	result, err := h.service.List(r.Context(), tenantID, filter, page)
	if err != nil {
		h.handleError(w, err)
		return
	}

	resp := make([]BUResponse, 0, len(result.Data))
	for _, bu := range result.Data {
		resp = append(resp, toBUResp(bu))
	}
	h.addNeverScanned(r, tenantID, resp)
	writeJSON(w, http.StatusOK, pagination.NewResult(resp, result.Total, page))
}

// Create creates a business unit.
func (h *BusinessUnitHandler) Create(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	var req CreateBURequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	bu, err := h.service.Create(r.Context(), asset.CreateBusinessUnitInput{
		TenantID: tenantID, Name: req.Name, Description: req.Description,
		OwnerName: req.OwnerName, OwnerEmail: req.OwnerEmail,
		Criticality: req.Criticality, RiskTolerance: req.RiskTolerance, ParentID: req.ParentID,
		Tags: req.Tags,
	})
	if err != nil {
		h.handleError(w, err)
		return
	}
	h.recordChange(r, h.logger, auditdom.ActionBusinessUnitCreated, auditdom.ResourceTypeBusinessUnit,
		bu.ID().String(), bu.Name(), nil, asset.AuditViewOf(bu), auditdom.SeverityLow, "Business unit created")
	writeJSON(w, http.StatusCreated, toBUResp(bu))
}

// Get retrieves a business unit.
func (h *BusinessUnitHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	bu, err := h.service.Get(r.Context(), tenantID, chi.URLParam(r, "id"))
	if err != nil {
		h.handleError(w, err)
		return
	}
	resp := []BUResponse{toBUResp(bu)}
	h.addNeverScanned(r, tenantID, resp)
	writeJSON(w, http.StatusOK, resp[0])
}

// addNeverScanned fills NeverScanned on the units with a risk score of 0:
// only there does it change what the score means.
func (h *BusinessUnitHandler) addNeverScanned(r *http.Request, tenantID string, units []BUResponse) {
	var ids []shared.ID
	for _, u := range units {
		if id, err := shared.IDFromString(u.ID); err == nil && u.AvgRiskScore == 0 && u.AssetCount > 0 {
			ids = append(ids, id)
		}
	}
	counts := h.service.NeverScanned(r.Context(), tenantID, ids)
	if counts == nil {
		return
	}
	for i := range units {
		id, err := shared.IDFromString(units[i].ID)
		if n, ok := counts[id]; err == nil && ok {
			units[i].NeverScanned = &n
		}
	}
}

// Update updates a business unit.
func (h *BusinessUnitHandler) Update(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	buID := chi.URLParam(r, "id")
	var req CreateBURequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	bu, before, err := h.service.UpdateWithBefore(r.Context(), asset.UpdateBusinessUnitInput{
		TenantID: tenantID, ID: buID, Name: req.Name, Description: req.Description,
		OwnerName: req.OwnerName, OwnerEmail: req.OwnerEmail,
		Criticality: req.Criticality, RiskTolerance: req.RiskTolerance, ParentID: req.ParentID,
		Tags:             req.Tags,
		CanChangeContext: canChangeBusinessContext(r),
		Reason:           req.Reason,
	})
	if err != nil {
		h.handleError(w, err)
		return
	}
	h.recordContextChange(r, auditdom.ActionBusinessUnitUpdated, auditdom.ResourceTypeBusinessUnit,
		bu.ID().String(), bu.Name(), before, asset.AuditViewOf(bu), before.Criticality, bu.Criticality().String(),
		req.Reason, "Business unit updated")
	writeJSON(w, http.StatusOK, toBUResp(bu))
}

// Delete deletes a business unit.
func (h *BusinessUnitHandler) Delete(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")
	name, err := h.service.Delete(r.Context(), tenantID, id)
	if err != nil {
		h.handleError(w, err)
		return
	}
	h.recordDeleted(r, h.logger, auditdom.ActionBusinessUnitDeleted, auditdom.ResourceTypeBusinessUnit,
		id, name, "Business unit deleted")
	w.WriteHeader(http.StatusNoContent)
}

// AddAsset links an asset to a business unit.
func (h *BusinessUnitHandler) AddAsset(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	buID := chi.URLParam(r, "id")
	var req struct {
		AssetID string `json:"asset_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if err := h.service.AddAsset(r.Context(), tenantID, buID, req.AssetID, canChangeBusinessContext(r)); err != nil {
		h.handleError(w, err)
		return
	}
	h.recordAssetLink(r, auditdom.ActionBusinessUnitAssetAdded, auditdom.ResourceTypeBusinessUnit, buID,
		req.AssetID, "Asset added to business unit")
	w.WriteHeader(http.StatusNoContent)
}

// RemoveAsset unlinks an asset from a business unit.
func (h *BusinessUnitHandler) RemoveAsset(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	buID := chi.URLParam(r, "id")
	assetID := chi.URLParam(r, "assetId")
	if err := h.service.RemoveAsset(r.Context(), tenantID, buID, assetID, canChangeBusinessContext(r)); err != nil {
		h.handleError(w, err)
		return
	}
	h.recordAssetLink(r, auditdom.ActionBusinessUnitAssetRemoved, auditdom.ResourceTypeBusinessUnit, buID,
		assetID, "Asset removed from business unit")
	w.WriteHeader(http.StatusNoContent)
}

func (h *BusinessUnitHandler) handleError(w http.ResponseWriter, err error) {
	if writeUniqueConflict(w, err) {
		return
	}
	// Not found answers with the resource name; a refused change (permission,
	// data scope) or an invalid input with the service's own sentence.
	apierror.WriteServiceError(w, h.logger, err, "business unit")
}

type CreateBURequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	OwnerName   string `json:"owner_name"`
	OwnerEmail  string `json:"owner_email"`
	// Optional. Pointer semantics: nil (omitted) leaves the field at its
	// default/current value. Criticality: critical|high|medium|low.
	// RiskTolerance: low|medium|high. ParentID: a same-tenant business_unit id,
	// or "" to clear the parent.
	Criticality   *string  `json:"criticality"`
	RiskTolerance *string  `json:"risk_tolerance"`
	ParentID      *string  `json:"parent_id"`
	Tags          []string `json:"tags"`
	// Reason is required when an update lowers the criticality; it is kept
	// in the audit log.
	Reason string `json:"reason,omitempty"`
}

type BUResponse struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Description   string  `json:"description"`
	OwnerName     string  `json:"owner_name,omitempty"`
	OwnerEmail    string  `json:"owner_email,omitempty"`
	Criticality   string  `json:"criticality"`
	RiskTolerance string  `json:"risk_tolerance"`
	ParentID      *string `json:"parent_id"`
	AssetCount    int     `json:"asset_count"`
	FindingCount  int     `json:"finding_count"`
	AvgRiskScore  float64 `json:"avg_risk_score"`
	// NeverScanned is how many of the unit's assets no scan reached yet;
	// only on a unit whose avg_risk_score is 0, absent when not known.
	NeverScanned         *int      `json:"never_scanned,omitempty"`
	CriticalFindingCount int       `json:"critical_finding_count"`
	Tags                 []string  `json:"tags"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

func toBUResp(bu *businessunit.BusinessUnit) BUResponse {
	var parentID *string
	if pid := bu.ParentID(); pid != nil {
		s := pid.String()
		parentID = &s
	}
	return BUResponse{
		ID: bu.ID().String(), Name: bu.Name(), Description: bu.Description(),
		OwnerName: bu.OwnerName(), OwnerEmail: bu.OwnerEmail(),
		Criticality: bu.Criticality().String(), RiskTolerance: bu.RiskTolerance().String(),
		ParentID:   parentID,
		AssetCount: bu.AssetCount(), FindingCount: bu.FindingCount(),
		AvgRiskScore: bu.AvgRiskScore(), CriticalFindingCount: bu.CriticalFindingCount(),
		Tags: bu.Tags(), CreatedAt: bu.CreatedAt(), UpdatedAt: bu.UpdatedAt(),
	}
}
