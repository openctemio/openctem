package handler

import (
	"encoding/json"
	"errors"
	"net/http"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
	"github.com/openctemio/openctem/server/internal/infra/http/filterquery"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	selection "github.com/openctemio/openctem/server/pkg/domain/assetselection"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// maxSelectionPreviewBody holds a rule of the largest size and the fields
// around it.
const maxSelectionPreviewBody = selection.MaxBytes + 1024

// SetSelections wires the preview of rules that choose assets.
func (h *AssetHandler) SetSelections(s *selectionapp.Service) { h.selections = s }

// PreviewSelectionRequest is a rule to try.
type PreviewSelectionRequest struct {
	// Purpose decides which fields the rule may use: scan.
	Purpose string `json:"purpose" enums:"scan"`
	// Selection is {"v":1,"filter":{...}}, the filter of POST /assets/search.
	Selection json.RawMessage `json:"selection" swaggertype:"object"`
}

// PreviewSelection handles POST /api/v1/assets/selection/preview
// @Summary      Preview a rule that chooses assets
// @Description  What a rule matches now, for the caller and inside their data scope: how many assets, how many of
// @Description  them are out of scope or have no scope entry, and the first 20 that are not out of scope. Nothing is
// @Description  stored. The numbers are advice: a scan resolves its rule again at every run and its target gate decides.
// @Description  matched stops at 20,000 (matched_capped when there are more).
// @Tags         Assets
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        request  body      PreviewSelectionRequest  true  "Rule and purpose"
// @Success      200      {object}  assetselection.Preview
// @Failure      400      {object}  apierror.Error
// @Failure      401      {object}  apierror.Error
// @Failure      403      {object}  apierror.Error
// @Failure      503      {object}  apierror.Error
// @Router       /assets/selection/preview [post]
func (h *AssetHandler) PreviewSelection(w http.ResponseWriter, r *http.Request) {
	var req PreviewSelectionRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSelectionPreviewBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	ctx := r.Context()
	if h.selections == nil {
		apierror.InternalError(errors.New("asset selections are not configured")).WriteJSON(w)
		return
	}
	p, err := h.selections.Preview(ctx, assetapp.ListCaller{TenantID: middleware.MustGetTenantID(ctx), UserID: middleware.GetUserID(ctx),
		IsAdmin: middleware.IsAdmin(ctx), APIKey: middleware.ReadsOnOwnScope(ctx)}, req.Selection, selection.Purpose(req.Purpose))
	if err != nil {
		if _, isFilter := filterspec.AsError(err); isFilter {
			filterquery.WriteError(w, err)
			return
		}
		if errors.Is(err, asset.ErrQueryTimeout) {
			apierror.QueryTimeout("The preview took too long; narrow the rule").WriteJSON(w)
			return
		}
		h.handleServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}
