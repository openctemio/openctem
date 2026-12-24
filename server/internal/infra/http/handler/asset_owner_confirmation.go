package handler

// Owner confirmation answers (docs/architecture/owner-confirmation.md).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/ownerconfirm"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// OwnerConfirmationAnswerer records owner confirmation answers
// (*assetapp.OwnerConfirmationService).
type OwnerConfirmationAnswerer interface {
	Answer(ctx context.Context, c assetapp.OwnerAnswerCaller, assetID, answer, note string) error
	AnswerBulk(ctx context.Context, c assetapp.OwnerAnswerCaller, assetIDs []string, answer, note string) (assetapp.OwnerBulkResult, error)
}

// SetOwnerConfirmation wires the owner confirmation answers. Without it the
// answer routes answer 503.
func (h *AssetHandler) SetOwnerConfirmation(s OwnerConfirmationAnswerer) { h.ownerConfirmation = s }

// OwnerConfirmationRequest is one answer.
type OwnerConfirmationRequest struct {
	// Answer is "mine" or "not_mine".
	Answer string `json:"answer"`
	// Note is optional, at most 500 characters.
	Note string `json:"note,omitempty"`
}

// OwnerConfirmationBulkRequest is one answer for many assets.
type OwnerConfirmationBulkRequest struct {
	AssetIDs []string `json:"asset_ids"`
	Answer   string   `json:"answer"`
	Note     string   `json:"note,omitempty"`
}

// OwnerConfirmationBulkResponse counts a bulk answer.
type OwnerConfirmationBulkResponse struct {
	// Answered: assets the answer was stored for.
	Answered int `json:"answered"`
	// Skipped: assets that are not in the caller's data scope, that the caller
	// may not answer for, that have nothing to confirm, or whose id is not valid.
	Skipped int `json:"skipped"`
}

// ownerAnswerCaller is who answers, from the authenticated request only.
func (h *AssetHandler) ownerAnswerCaller(r *http.Request) assetapp.OwnerAnswerCaller {
	ctx := r.Context()
	person := middleware.GetUsername(ctx)
	if person == "" {
		person = middleware.GetEmail(ctx)
	}
	if person == "" {
		person = "An owner"
	}
	return assetapp.OwnerAnswerCaller{
		TenantID: middleware.MustGetTenantID(ctx),
		UserID:   middleware.GetUserID(ctx),
		Person:   person,
		CanWrite: middleware.HasPermission(ctx, permission.AssetsWrite.String()),
		Audit:    h.buildAuditContext(r),
	}
}

// writeOwnerConfirmationError maps the service's errors.
func (h *AssetHandler) writeOwnerConfirmationError(w http.ResponseWriter, err error) {
	if errors.Is(err, assetapp.ErrOwnerNothingToConfirm) {
		apierror.FromCode(apierror.CodeOwnerNothingToConfirm).WriteJSON(w)
		return
	}
	h.handleServiceError(w, err)
}

// AnswerOwnerConfirmation handles POST /api/v1/assets/{id}/owner-confirmation
// @Summary      Answer the owner confirmation of an asset
// @Description  A listed owner of the asset (or someone who can edit assets) says the asset is theirs ("mine") or is not theirs ("not_mine", with an optional note). "not_mine" never changes the owners: it raises the asset for an administrator and tells the owners and administrators. Every answer is audited. 404 when the asset is outside the caller's data scope, 403 when the caller is not an owner, 409 when the asset has nothing to confirm.
// @Tags         Assets
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id       path      string                    true  "Asset ID"
// @Param        request  body      OwnerConfirmationRequest  true  "The answer"
// @Success      204
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /assets/{id}/owner-confirmation [post]
func (h *AssetHandler) AnswerOwnerConfirmation(w http.ResponseWriter, r *http.Request) {
	if h.ownerConfirmation == nil {
		apierror.ServiceUnavailable("Owner confirmation is not available").WriteJSON(w)
		return
	}
	var req OwnerConfirmationRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := h.ownerConfirmation.Answer(r.Context(), h.ownerAnswerCaller(r), r.PathValue("id"), req.Answer, req.Note); err != nil {
		h.writeOwnerConfirmationError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AnswerOwnerConfirmationBulk handles POST /api/v1/assets/owner-confirmation/bulk
// @Summary      Answer the owner confirmation of many assets
// @Description  The same answer for up to 200 assets. An asset outside the caller's data scope, one the caller may not answer for, or one with nothing to confirm is skipped and counted; the others are answered. Owners are never changed.
// @Tags         Assets
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        request  body      OwnerConfirmationBulkRequest  true  "The assets and the answer"
// @Success      200  {object}  OwnerConfirmationBulkResponse
// @Failure      400  {object}  apierror.Error
// @Router       /assets/owner-confirmation/bulk [post]
func (h *AssetHandler) AnswerOwnerConfirmationBulk(w http.ResponseWriter, r *http.Request) {
	if h.ownerConfirmation == nil {
		apierror.ServiceUnavailable("Owner confirmation is not available").WriteJSON(w)
		return
	}
	var req OwnerConfirmationBulkRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if !requestIDs(w, fieldAssetIDs, &req.AssetIDs, ownerconfirm.MaxBulk) {
		return
	}
	res, err := h.ownerConfirmation.AnswerBulk(r.Context(), h.ownerAnswerCaller(r), req.AssetIDs, req.Answer, req.Note)
	if err != nil {
		h.writeOwnerConfirmationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, OwnerConfirmationBulkResponse{Answered: res.Answered, Skipped: res.Skipped})
}
