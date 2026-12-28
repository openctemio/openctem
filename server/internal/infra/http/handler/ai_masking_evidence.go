package handler

import (
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
)

// AllowAIEvidenceRequest names the connection as it was shown.
type AllowAIEvidenceRequest struct {
	Connection string `json:"connection" validate:"required,oneof=own platform"`
	Provider   string `json:"provider" validate:"max=64"`
	BaseURL    string `json:"base_url" validate:"max=512"`
	Mark       string `json:"mark" validate:"max=64"`
	// Version is the connection's version the person saw. Another one, or none: 409.
	Version string `json:"version" validate:"max=64"`
}

// AllowEvidence handles POST /api/v1/organization/settings/ai/masking/evidence
// @Summary      Send what scanners recorded to the AI model
// @Description  Lets the connection in use get requests and answers, output of tools and package versions of findings, within the data class of the work. Login data (cookies, tokens, passwords, bodies of a sign-in) is removed first, for every model; what cannot be cleaned is left out. Off by default. The body names the connection, provider, address and mark that were shown and the version of the connection: when the saved ones differ, or the version is missing, 409. Another provider, address, model, sign-in, set of extra headers, certificate authority or mark ends it. Not offered for AI workers. Owners and administrators; needs a recent sign-in; audited critical, and owners and administrators are told.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body AllowAIEvidenceRequest true "Confirmed connection"
// @Success      200  {object}  AIMaskingResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /organization/settings/ai/masking/evidence [post]
func (h *AIMaskingHandler) AllowEvidence(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTenantID(r.Context())
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	req, ok := decodeAIMaskingJSON[AllowAIEvidenceRequest](w, r, h.validator, 4<<10)
	if !ok {
		return
	}
	v, err := h.store.AllowEvidence(r.Context(), tenantID,
		tenantai.EvidenceInput{Connection: req.Connection, Provider: req.Provider, BaseURL: req.BaseURL, Mark: req.Mark, Version: req.Version}, h.actx(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAIMaskingResponse(v))
}

// StopEvidence handles DELETE /api/v1/organization/settings/ai/masking/evidence
// @Summary      Stop sending what scanners recorded to the AI model
// @Description  Counts from the next question to the model on. One click, no recent sign-in. Owners and administrators; audited.
// @Tags         Tenants
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AIMaskingResponse
// @Router       /organization/settings/ai/masking/evidence [delete]
func (h *AIMaskingHandler) StopEvidence(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTenantID(r.Context())
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	v, err := h.store.StopEvidence(r.Context(), tenantID, h.actx(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAIMaskingResponse(v))
}
