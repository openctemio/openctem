package handler

import (
	"encoding/json"
	"net/http"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
)

// AssetRestoreRequest names deleted assets to bring back.
type AssetRestoreRequest struct {
	AssetIDs []string `json:"asset_ids" validate:"required,min=1,max=100,dive,uuid"`
}

// AssetRestoreResponse says what came back and what did not.
type AssetRestoreResponse struct {
	Restored []RestoredAssetItem `json:"restored"`
	Failed   []AssetRestoreError `json:"failed"`
}

// RestoredAssetItem is one asset that is back.
type RestoredAssetItem struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// LeftOut counts the links that did not come back because what they point
	// at is gone (a deleted group, a person who left the organization).
	LeftOut int `json:"left_out"`
}

// AssetRestoreError is one asset that was not restored.
type AssetRestoreError struct {
	ID string `json:"id"`
	// Reason: not_found (unknown, purged, not deleted, or not the caller's to
	// restore), name_in_use (another asset has the name now), limit_reached,
	// error.
	Reason string `json:"reason" enums:"not_found,name_in_use,limit_reached,error"`
}

// BulkRestore handles POST /api/v1/assets/bulk/reactivate
// @Summary      Restore deleted assets
// @Description  Undoes DELETE /assets/{id} until the asset is purged (30 days after the delete): each asset returns under its name with its relationships, groups, owners, access, services and components. `left_out` counts links that did not return because their other end is gone. A caller limited to a data scope can restore only what they deleted themselves; any other id is `not_found`. Assets deleted before this existed cannot be restored.
// @Tags         Assets
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        request  body      AssetRestoreRequest  true  "Assets (at most 100)"
// @Success      200  {object}  AssetRestoreResponse
// @Failure      400  {object}  map[string]string
// @Failure      401  {object}  map[string]string
// @Failure      403  {object}  map[string]string
// @Router       /assets/bulk/reactivate [post]
func (h *AssetHandler) BulkRestore(w http.ResponseWriter, r *http.Request) {
	var req AssetRestoreRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	done, err := h.service.RestoreAssets(r.Context(), middleware.MustGetTenantID(r.Context()), req.AssetIDs)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	res := AssetRestoreResponse{Restored: []RestoredAssetItem{}, Failed: []AssetRestoreError{}}
	for _, d := range done {
		if d.Reason != "" {
			res.Failed = append(res.Failed, AssetRestoreError{ID: d.ID, Reason: d.Reason})
			continue
		}
		res.Restored = append(res.Restored, RestoredAssetItem{ID: d.ID, Name: d.Name, LeftOut: d.LeftOut})
		h.auditAsset(r, auditdom.ActionAssetRestored, d.ID, d.Name, "Deleted asset restored",
			map[string]any{"left_out": d.LeftOut})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(res)
}
