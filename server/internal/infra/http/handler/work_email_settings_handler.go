package handler

import (
	"encoding/json"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// WorkEmailSettingsHandler serves whether an organization e-mails people about
// their own work (docs/specs/personal-email.md).
type WorkEmailSettingsHandler struct {
	configAuditor
	service *workmail.Service
	logger  *logger.Logger
}

// NewWorkEmailSettingsHandler creates the handler.
func NewWorkEmailSettingsHandler(s *workmail.Service, log *logger.Logger) *WorkEmailSettingsHandler {
	return &WorkEmailSettingsHandler{service: s, logger: log}
}

// WorkEmailSettingsRequest changes the setting. Send one of the two.
type WorkEmailSettingsRequest struct {
	Enabled       *bool `json:"enabled,omitempty"`
	DismissNotice bool  `json:"dismiss_notice,omitempty"`
}

// Get handles GET /api/v1/organization/settings/work-email.
// @Summary      Get the personal email setting
// @Description  Whether the organization emails people about their own work, and since when. notice is true while an organization from before this feature has not decided yet.
// @Tags         Tenants
// @Produce      json
// @Success      200  {object}  workmail.Settings
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/work-email [get]
func (h *WorkEmailSettingsHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	h.write(w, r, tenantID)
}

// Update handles PUT /api/v1/organization/settings/work-email.
// @Summary      Turn personal email on or off
// @Description  Turning it on emails people only about what happens from then on. dismiss_notice hides the administrators' notice and changes nothing else. Audited.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Param        body  body      WorkEmailSettingsRequest  true  "Setting"
// @Success      200   {object}  workmail.Settings
// @Failure      400   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /organization/settings/work-email [put]
func (h *WorkEmailSettingsHandler) Update(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10))
	dec.DisallowUnknownFields()
	var req WorkEmailSettingsRequest
	if err := dec.Decode(&req); err != nil || (req.Enabled == nil) == !req.DismissNotice {
		apierror.BadRequest("Send enabled or dismiss_notice").WriteJSON(w)
		return
	}
	// A caller that is no person (an API key) leaves the author empty.
	by, _ := shared.IDFromString(middleware.GetUserID(r.Context()))
	if req.DismissNotice {
		if err := h.service.DismissNotice(r.Context(), tenantID, by); err != nil {
			h.fail(w, err)
			return
		}
		h.write(w, r, tenantID)
		return
	}
	changed, err := h.service.Switch(r.Context(), tenantID, *req.Enabled, by)
	if err != nil {
		h.fail(w, err)
		return
	}
	if changed {
		const field = "enabled"
		h.recordChange(r, h.logger, audit.ActionTenantWorkEmailUpdated, audit.ResourceTypeTenant, tenantID.String(), "",
			map[string]any{field: !*req.Enabled}, map[string]any{field: *req.Enabled}, audit.SeverityMedium, "Personal email setting updated")
	}
	h.write(w, r, tenantID)
}

func (h *WorkEmailSettingsHandler) tenant(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	id, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return shared.ID{}, false
	}
	return id, true
}

func (h *WorkEmailSettingsHandler) write(w http.ResponseWriter, r *http.Request, tenantID shared.ID) {
	s, err := h.service.ReadSettings(r.Context(), tenantID)
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s)
}

func (h *WorkEmailSettingsHandler) fail(w http.ResponseWriter, err error) {
	h.logger.Error("work e-mail settings", "error", logger.SanitizeError(err))
	apierror.InternalError(err).WriteJSON(w)
}
