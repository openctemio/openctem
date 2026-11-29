package handler

// CI settings (docs/rfcs/RFC-051-ci-runner-identity-and-gate.md): whether the
// organization accepts CI results sent with a sensor key, and whether
// decisions reopen blocked merge requests
// (docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md, "Verdict
// revisions").

import (
	"context"
	"encoding/json"
	"net/http"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// CISettingsService reads and writes a tenant's CI settings.
type CISettingsService interface {
	GetSettings(ctx context.Context, tenantID shared.ID) (cirunapp.Settings, error)
	UpdateSettings(ctx context.Context, tenantID shared.ID, in cirunapp.SettingsUpdate, a cirunapp.Actor) (cirunapp.Settings, error)
}

// SetSettingsService wires the CI settings endpoints.
func (h *CIAdminHandler) SetSettingsService(svc CISettingsService) { h.settings = svc }

// CISettingsRequest changes the CI settings.
type CISettingsRequest struct {
	// RequireOIDC refuses CI results sent with a sensor key (a CI job must
	// use its provider's OIDC identity).
	RequireOIDC *bool `json:"require_oidc"`
	// ReopenOnDecision: final decisions in the platform re-judge blocked
	// pull and merge requests.
	ReopenOnDecision *bool `json:"reopen_on_decision"`
	// ResumeReopenUserIDs resumes people the circuit breaker paused and
	// releases their held reopens (owners only).
	ResumeReopenUserIDs []string `json:"resume_reopen_user_ids"`
}

// GetSettings handles GET /api/v1/ci/settings
// @Summary      CI settings
// @Description  Whether the organization requires the CI job's OIDC identity for CI results (a CI sensor's key is then refused; on for organizations created since this setting exists), whether final decisions reopen blocked merge requests, and the people whose reopens are held by the circuit breaker.
// @Tags         CI
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  cirunapp.Settings
// @Router       /ci/settings [get]
func (h *CIAdminHandler) GetSettings(w http.ResponseWriter, r *http.Request) {
	if h.settings == nil {
		apierror.NotFound("CI settings").WriteJSON(w)
		return
	}
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	s, err := h.settings.GetSettings(r.Context(), tenantID)
	if err != nil {
		h.writeErr(w, err, "read CI settings", "CI settings")
		return
	}
	ciWriteJSON(w, http.StatusOK, s)
}

// UpdateSettings handles PUT /api/v1/ci/settings
// @Summary      Change the CI settings
// @Description  Turning require_oidc off lets CI sensors authenticate with a sensor key again (audited at high severity). reopen_on_decision turns re-judging after decisions on or off. resume_reopen_user_ids (owners only) resumes people the circuit breaker paused and judges their held merge requests again. Fields left out keep their value.
// @Tags         CI
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body CISettingsRequest true "CI settings"
// @Success      200  {object}  cirunapp.Settings
// @Failure      400  {object}  apierror.Error
// @Router       /ci/settings [put]
func (h *CIAdminHandler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	if h.settings == nil {
		apierror.NotFound("CI settings").WriteJSON(w)
		return
	}
	tenantID, ok := h.tenant(w, r)
	if !ok {
		return
	}
	limitBody(w, r)
	var req CISettingsRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil ||
		(req.RequireOIDC == nil && req.ReopenOnDecision == nil && len(req.ResumeReopenUserIDs) == 0) {
		apierror.BadRequest("require_oidc, reopen_on_decision or resume_reopen_user_ids is required").WriteJSON(w)
		return
	}
	if len(req.ResumeReopenUserIDs) > cirunapp.MaxResumeReopen {
		apierror.BadRequest("too many resume_reopen_user_ids").WriteJSON(w)
		return
	}
	in := cirunapp.SettingsUpdate{RequireOIDC: req.RequireOIDC, ReopenOnDecision: req.ReopenOnDecision}
	for _, raw := range req.ResumeReopenUserIDs {
		id, err := shared.IDFromString(raw)
		if err != nil {
			apierror.BadRequest("resume_reopen_user_ids must be user ids").WriteJSON(w)
			return
		}
		in.ResumeReopenUserIDs = append(in.ResumeReopenUserIDs, id)
	}
	s, err := h.settings.UpdateSettings(r.Context(), tenantID, in, h.actor(r))
	if err != nil {
		h.writeErr(w, err, "change CI settings", "CI settings")
		return
	}
	ciWriteJSON(w, http.StatusOK, s)
}
