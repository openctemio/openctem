package handler

import (
	"context"
	"net/http"
	"time"

	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/organizationsetup"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/safego"
	_ "github.com/openctemio/openctem/server/pkg/apierror" // the API description names its Error
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// organizationLogTimeout bounds writing a platform change to the log of every
// organization.
const organizationLogTimeout = 10 * time.Minute

// OrganizationIDs lists the active organizations.
type OrganizationIDs interface {
	ListActiveTenantIDs(ctx context.Context) ([]shared.ID, error)
}

// OrganizationSetupResponse is whether organization owners may set up their own
// sign-in.
type OrganizationSetupResponse struct {
	Owners bool `json:"owners"`
	// NeedsAnswer is true after an upgrade until an administrator allows it or
	// keeps it as it is.
	NeedsAnswer bool `json:"needs_answer"`
	// Source: console, migration or default.
	Source  string `json:"source"`
	Version int    `json:"version"`
	SettingChange
}

// UpdateOrganizationSetupRequest turns the setting on or off.
type UpdateOrganizationSetupRequest struct {
	Owners  bool   `json:"owners"`
	Reason  string `json:"reason"`
	Version int    `json:"version"`
}

func (h *AdminPlatformSettingsHandler) organizationSetupResponse(ctx context.Context, s organizationsetup.Settings) OrganizationSetupResponse {
	return OrganizationSetupResponse{Owners: s.Owners, NeedsAnswer: s.NeedsAnswer, Source: s.Source, Version: s.Version,
		SettingChange: h.change(ctx, s.UpdatedAt, s.UpdatedBy)}
}

// GetOrganizationSetup returns whether owners may set up their own sign-in.
// @Summary      Get who sets up organization sign-in
// @Description  Whether organization owners may set up their organization's sign-in, and whether an upgrade left the question open. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  OrganizationSetupResponse
// @Security     AdminAuth
// @Router       /admin/settings/organization-setup [get]
func (h *AdminPlatformSettingsHandler) GetOrganizationSetup(w http.ResponseWriter, r *http.Request) {
	s, err := h.OrganizationSetup.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "organization sign-in setup", err)
		return
	}
	writeJSON(w, http.StatusOK, h.organizationSetupResponse(r.Context(), s))
}

// KeepOrganizationSetup answers the question an upgrade leaves open with "keep
// as it is".
// @Summary      Keep organization sign-in setup with the platform
// @Description  Answers the question an upgrade leaves open: owners still may not set up sign-in. Needs no reason and no fresh confirmation, because nothing opens. Audited. 409 when the question is already answered.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  OrganizationSetupResponse
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/organization-setup/keep [post]
func (h *AdminPlatformSettingsHandler) KeepOrganizationSetup(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	s, err := h.OrganizationSetup.Keep(r.Context(), actor, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "organization sign-in setup", err)
		return
	}
	writeJSON(w, http.StatusOK, h.organizationSetupResponse(r.Context(), s))
}

// UpdateOrganizationSetup turns "owners set up their own sign-in" on or off.
// @Summary      Change who sets up organization sign-in
// @Description  Needs a fresh confirmation and a reason. Audited critical and in the log of every active organization; every administrator is told. Applies without a restart.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateOrganizationSetupRequest  true  "Setting"
// @Success      200  {object}  OrganizationSetupResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/organization-setup [put]
func (h *AdminPlatformSettingsHandler) UpdateOrganizationSetup(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateOrganizationSetupRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	s, err := h.OrganizationSetup.Update(r.Context(), actor, req.Owners, req.Reason, req.Version, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "organization sign-in setup", err)
		return
	}
	h.logOwnerSetupChanged(r, req.Owners)
	writeJSON(w, http.StatusOK, h.organizationSetupResponse(r.Context(), s))
}

// logOwnerSetupChanged writes the change to the audit log of every active
// organization, after the answer: there may be thousands. The platform's own
// entry is already written.
func (h *AdminPlatformSettingsHandler) logOwnerSetupChanged(r *http.Request, owners bool) {
	if h.OrganizationAudit == nil || h.OrganizationIDs == nil {
		return
	}
	message := "The platform administrator no longer lets owners set up sign-in"
	if owners {
		message = "The platform administrator lets owners set up sign-in"
	}
	actx := adminAuditContext(r, "")
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), organizationLogTimeout)
	safego.Go(h.logger, "audit:owner-setup-changed", func() {
		defer cancel()
		ids, err := h.OrganizationIDs.ListActiveTenantIDs(ctx)
		if err != nil {
			h.logger.Error("list organizations to record a platform change", "error", logger.SanitizeError(err))
			return
		}
		failed := 0
		for _, id := range ids {
			a := actx
			a.TenantID = id.String()
			event := auditsvc.NewSuccessEvent(audit.ActionSSOOwnerSetupChanged, audit.ResourceTypeSettings, id.String()).
				WithMessage(message).
				WithMetadata("owners", owners)
			if err := h.OrganizationAudit.LogEvent(ctx, a, event); err != nil {
				failed++
			}
		}
		if failed > 0 {
			h.logger.Error("a platform change is missing in some organizations' audit logs", "failed", failed, "organizations", len(ids))
		}
	})
}
