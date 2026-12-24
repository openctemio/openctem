package handler

import (
	"context"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/app/secondapprovalpolicy"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
)

// CodeSecondApproverRequired is the 409 code of turning the second approval
// on while no other platform owner can approve.
const CodeSecondApproverRequired apierror.Code = "SECOND_APPROVER_REQUIRED"

// secondApprovalSwitch answers whether opening a private range and giving a
// platform role ask for a second approval. It answers true when it cannot
// tell (fail closed).
type secondApprovalSwitch interface {
	Required(ctx context.Context) bool
}

// SecondApprovalSettingResponse is the optional second approval of private
// network ranges and platform roles.
type SecondApprovalSettingResponse struct {
	// Enabled: those two acts ask for a second platform owner.
	Enabled bool `json:"enabled"`
	// Source: console or default (off).
	Source string `json:"source"`
	// CanEnable: another platform owner can approve, so it can be turned on.
	CanEnable bool `json:"can_enable"`
	Version   int  `json:"version"`
	SettingChange
}

// UpdateSecondApprovalRequest turns the setting on or off.
type UpdateSecondApprovalRequest struct {
	Enabled *bool  `json:"enabled"`
	Reason  string `json:"reason"`
	Version int    `json:"version"`
}

func (h *AdminPlatformSettingsHandler) secondApprovalResponse(r *http.Request, actor *admin.AdminUser, s secondapprovalpolicy.Settings) SecondApprovalSettingResponse {
	can := true
	if h.approvals != nil {
		active, err := h.approvals.Active(r.Context(), actor)
		if err != nil {
			h.logger.Error("second approval availability", "error", sanitizeLogField(err.Error()))
		}
		can = err == nil && active
	}
	return SecondApprovalSettingResponse{Enabled: s.Enabled, Source: s.Source, CanEnable: can,
		Version: s.Version, SettingChange: h.change(r.Context(), s.UpdatedAt, s.UpdatedBy)}
}

// secondApprovalAsked reports whether opening a private range asks for a
// second approval: the setting is on, or cannot be read.
func (h *AdminPlatformSettingsHandler) secondApprovalAsked(ctx context.Context) bool {
	return h.SecondApproval.Required(ctx)
}

// GetSecondApproval returns whether private networks and platform roles ask for a second approval.
// @Summary      Get the second approval setting
// @Description  Whether opening private network ranges and giving a platform role also need another platform owner's approval (off until turned on), and whether another owner can approve now. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  SecondApprovalSettingResponse
// @Security     AdminAuth
// @Router       /admin/settings/second-approval [get]
func (h *AdminPlatformSettingsHandler) GetSecondApproval(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	s, err := h.SecondApproval.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "second approval setting", err)
		return
	}
	writeJSON(w, http.StatusOK, h.secondApprovalResponse(r, actor, s))
}

// UpdateSecondApproval turns the second approval of private networks and platform roles on or off.
// @Summary      Change the second approval setting
// @Description  Platform owner with a fresh step-up and a reason. Turning it on needs another platform owner who can approve (409 otherwise). Turning it off needs that owner's approval first (428 SECOND_APPROVAL_REQUIRED) or the single owner fallback. Audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateSecondApprovalRequest  true  "Setting"
// @Success      200  {object}  SecondApprovalSettingResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Failure      428  {object}  apierror.Error  "SECOND_APPROVAL_REQUIRED"
// @Security     AdminAuth
// @Router       /admin/settings/second-approval [put]
func (h *AdminPlatformSettingsHandler) UpdateSecondApproval(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateSecondApprovalRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		apierror.BadRequest("enabled must be true or false").WriteJSON(w)
		return
	}
	if _, err := consolesetting.CheckReason(req.Reason); err != nil {
		h.writeSettingError(w, "second approval setting", err)
		return
	}
	var grant *adminapproval.Grant
	if *req.Enabled {
		// Turning it on with nobody to approve would only lock the two acts.
		if h.approvals != nil {
			active, err := h.approvals.Active(r.Context(), actor)
			if err != nil {
				h.logger.Error("second approval availability", "error", sanitizeLogField(err.Error()))
				apierror.ServiceUnavailable("The approval check could not run, so the setting was not changed. Try again.").WriteJSON(w)
				return
			}
			if !active {
				apierror.New(http.StatusConflict, CodeSecondApproverRequired,
					"No other platform owner can approve yet. Add another platform owner, then turn this on.").WriteJSON(w)
				return
			}
		}
	} else if h.SecondApproval.Required(r.Context()) {
		// SECURITY: turning the rule off is itself protected while it is on
		// (or cannot be read). Saving off while it is readable and off changes
		// nothing, so nothing is asked.
		g, ok := requireSecondApprovalWithReason(w, r, h.approvals, actor, admin.ApprovalSecondApprovalOff, "off", req.Reason, h.logger)
		if !ok {
			return
		}
		grant = g
	}
	s, err := h.SecondApproval.Update(r.Context(), actor, *req.Enabled, req.Reason, req.Version, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		releaseSecondApproval(r, h.approvals, actor, grant)
		h.writeSettingError(w, "second approval setting", err)
		return
	}
	writeJSON(w, http.StatusOK, h.secondApprovalResponse(r, actor, s))
}
