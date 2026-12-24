package handler

// Entra ID directory lookup by domain (spec:
// server/docs/specs/identity-provider-sign-in.md, R7, R8, R20).

import (
	"encoding/json"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/pkg/apierror"
)

// directoryLookupRequest names the domain to look up.
type directoryLookupRequest struct {
	Domain string `json:"domain"`
}

// LookupDirectory handles POST /api/v1/admin/tenants/{tenantId}/sso/entra-directory.
// @Summary Find the Microsoft Entra ID directory of a domain
// @Description Platform admin console: returns the directory (tenant) ID a domain belongs to, so the administrator sees it before saving. Reads Microsoft's public document for the domain; changes nothing. 400 when the text is not a domain, no single directory has it, or Microsoft gave no answer.
// @Tags Admin Organization SSO
// @Accept json
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Param body body directoryLookupRequest true "Domain"
// @Success 200 {object} auth.EntraDirectory
// @Failure 400 {object} apierror.Error "Bad Request"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/entra-directory [post]
func (h *SSOHandler) LookupDirectory(w http.ResponseWriter, r *http.Request) {
	var req directoryLookupRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	var found *auth.EntraDirectory
	found, err := h.ssoService.LookupEntraDirectory(r.Context(), req.Domain)
	if err != nil {
		h.handleAdminError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, found)
}

// updateDirectoryDomain checks the domain of an update against the directory
// it is saved with. Nil: the request does not name one.
func (h *SSOHandler) updateDirectoryDomain(r *http.Request, tenantID, id string, req UpdateProviderRequest) (*string, error) {
	if req.DirectoryDomain == nil {
		return nil, nil //nolint:nilnil // no domain in the request
	}
	current, err := h.ssoService.GetProvider(r.Context(), tenantID, id)
	if err != nil {
		return nil, err
	}
	directory := current.TenantIdentifier()
	if req.TenantIdentifier != nil {
		directory = *req.TenantIdentifier
	}
	domain, err := h.ssoService.CheckDirectoryDomain(r.Context(), string(current.Provider()), directory, *req.DirectoryDomain)
	if err != nil {
		return nil, err
	}
	return &domain, nil
}
