package handler

import (
	"encoding/json"
	"net/http"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// BranchStateSettingsResponse is how the organization shows a finding's
// per-branch state.
type BranchStateSettingsResponse struct {
	// StaleAfterDays: an open occurrence last seen longer ago reads "not
	// scanned since <date>" (1 to 365; 30 by default).
	StaleAfterDays int `json:"stale_after_days"`
}

// BranchStateSettingsRequest replaces the setting.
type BranchStateSettingsRequest struct {
	StaleAfterDays int `json:"stale_after_days"`
}

// GetBranchStateSettings handles GET /api/v1/organization/settings/branch-state.
// @Summary      Get the branch state settings
// @Description  How a finding's per-branch state is shown: an open occurrence last seen more than stale_after_days ago reads "not scanned since <date>".
// @Tags         Tenants
// @Produce      json
// @Success      200     {object}  BranchStateSettingsResponse
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/branch-state [get]
func (h *TenantHandler) GetBranchStateSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	bs, err := h.service.GetBranchStateSettings(r.Context(), tenantID.String())
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionBranchState)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(BranchStateSettingsResponse{StaleAfterDays: bs.StaleAfterDays})
}

// UpdateBranchStateSettings handles PUT /api/v1/organization/settings/branch-state.
// @Summary      Replace the branch state settings
// @Description  Sets after how many days (1 to 365) an open branch occurrence reads "not scanned since <date>". Display only: it changes no status. Audited.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Param        body  body  BranchStateSettingsRequest  true  "Branch state settings"
// @Success      200     {object}  BranchStateSettingsResponse
// @Failure      400     {object}  apierror.Error
// @Failure      403     {object}  apierror.Error
// @Failure      409     {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/branch-state [put]
func (h *TenantHandler) UpdateBranchStateSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	decoder.DisallowUnknownFields()
	var req BranchStateSettingsRequest
	if err := decoder.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	bs, err := h.service.UpdateBranchStateSettings(settingsWriteCtx(r), tenantID.String(),
		tenant.BranchStateSettings{StaleAfterDays: req.StaleAfterDays}, h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	h.writeSectionETag(w, r, tenantID, tenant.SectionBranchState)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(BranchStateSettingsResponse{StaleAfterDays: bs.EffectiveStaleAfterDays()})
}
