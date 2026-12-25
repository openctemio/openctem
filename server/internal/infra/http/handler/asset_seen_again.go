package handler

import (
	"encoding/json"
	"net/http"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
)

// fieldAssetIDs names a list of assets in requests and in audit metadata.
const fieldAssetIDs = "asset_ids"

// AssetKeepHiddenRequest names the assets that stay archived or retired.
type AssetKeepHiddenRequest struct {
	AssetIDs []string `json:"asset_ids" validate:"required,min=1,max=100,dive,uuid"`
}

// AssetKeepHiddenResponse counts what the answer did.
type AssetKeepHiddenResponse struct {
	// Updated: assets that are hidden again.
	Updated int `json:"updated"`
	// Failed: ids that are missing, of another organization, outside the
	// caller's data scope, or of an asset that was not seen again.
	Failed int `json:"failed"`
}

// KeepHidden handles POST /api/v1/assets/bulk/keep-hidden
// @Summary      Keep assets hidden that were seen again
// @Description  An asset that a person archived or retired and that proves to be in use more than a day later (a reported finding, a live answer or a CI run, not a mere listing) is shown with its findings (`out_of_scope_kind` archived_seen or retired_seen). This says that it stays hidden: it leaves the lists and figures again and is not asked about again until it is brought back. To bring it back, activate the asset or end its exclusion. Assets outside the caller's data scope are not changed and count as failed.
// @Tags         Assets
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        request  body      AssetKeepHiddenRequest  true  "Assets (at most 100)"
// @Success      200  {object}  AssetKeepHiddenResponse
// @Failure      400  {object}  map[string]string
// @Failure      401  {object}  map[string]string
// @Failure      403  {object}  map[string]string
// @Router       /assets/bulk/keep-hidden [post]
func (h *AssetHandler) KeepHidden(w http.ResponseWriter, r *http.Request) {
	var req AssetKeepHiddenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	res, err := h.service.KeepAssetsHidden(r.Context(), middleware.MustGetTenantID(r.Context()), req.AssetIDs)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	if len(res.Kept) > 0 {
		h.auditAsset(r, auditdom.ActionAssetKeptHidden, "", "", "Assets seen again stay hidden",
			map[string]any{fieldAssetIDs: res.Kept, bulkOutcomeFailed: res.Failed})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(AssetKeepHiddenResponse{Updated: len(res.Kept), Failed: res.Failed})
}
