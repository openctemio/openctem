package handler

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/openctemio/ctis/v2/importer"

	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	apikeydom "github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/serviceaccount"
)

// API keys of a service account. The generic /api/v1/api-keys routes always
// act for the caller (a member sees and mints only their own keys); these act
// for one service account of the caller's organization, which must exist in
// that organization before anything else happens (another organization's
// account, or a person, reads as not found).

// serviceAccountID resolves {id} to a service account of the caller's
// organization, writing the error response when it is not one.
func (h *ServiceAccountHandler) serviceAccountID(w http.ResponseWriter, r *http.Request) (string, bool) {
	ctx := r.Context()
	a, err := h.service.Get(ctx, middleware.MustGetTenantID(ctx), chi.URLParam(r, "id"))
	if err != nil {
		h.writeError(w, err)
		return "", false
	}
	return a.ID.String(), true
}

func (h *ServiceAccountHandler) keysAvailable(w http.ResponseWriter) bool {
	if h.keys == nil {
		apierror.ServiceUnavailable("API keys are not available").WriteJSON(w)
		return false
	}
	return true
}

// ListKeys handles GET /api/v1/service-accounts/{id}/api-keys
// @Summary List a service account's API keys
// @Tags service-accounts
// @Produce json
// @Param id path string true "Service account ID"
// @Success 200 {object} ListResponse[APIKeyResponse]
// @Security BearerAuth
// @Router /service-accounts/{id}/api-keys [get]
func (h *ServiceAccountHandler) ListKeys(w http.ResponseWriter, r *http.Request) {
	// Key lists are for owners and administrators only (owner decision
	// 2026-10-02): they show every key prefix, scope and creator of an
	// integration identity. The route enforces it too; this keeps the handler
	// safe when mounted elsewhere.
	if !middleware.IsAdmin(r.Context()) {
		apierror.Forbidden("Admin access required").WriteJSON(w)
		return
	}
	if !h.keysAvailable(w) {
		return
	}
	accountID, ok := h.serviceAccountID(w, r)
	if !ok {
		return
	}
	paging, ok := listPage(w, r, 50)
	if !ok {
		return
	}
	result, err := h.keys.List(r.Context(), apikey.ListInput{
		TenantID: middleware.MustGetTenantID(r.Context()),
		UserID:   accountID,
		Page:     paging.Page,
		PerPage:  paging.PerPage,
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	data := make([]APIKeyResponse, len(result.Data))
	for i, k := range result.Data {
		data[i] = toAPIKeyResponse(r.Context(), k)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ListResponse[APIKeyResponse]{
		Data: data, Total: result.Total, Page: result.Page, PerPage: result.PerPage, TotalPages: result.TotalPages,
	})
}

// KeyReach handles GET /api/v1/service-accounts/{id}/api-keys/reach
// @Summary Assets a new key of a service account would read
// @Description Counts the assets of the service account's teams, direct grants and ownership.
// @Tags service-accounts
// @Produce json
// @Param id path string true "Service account ID"
// @Success 200 {object} APIKeyReachResponse
// @Failure 404 {object} apierror.Error
// @Security BearerAuth
// @Router /service-accounts/{id}/api-keys/reach [get]
func (h *ServiceAccountHandler) KeyReach(w http.ResponseWriter, r *http.Request) {
	if !h.keysAvailable(w) {
		return
	}
	tenantID, ok := middleware.GetTenantIDFromContext(r.Context())
	if !ok {
		apierror.Forbidden("Insufficient permissions").WriteJSON(w)
		return
	}
	// Only an account of the caller's organization: a person reads as not found.
	account, err := h.service.Get(r.Context(), tenantID.String(), chi.URLParam(r, "id"))
	if err != nil {
		h.writeError(w, err)
		return
	}
	n, known, err := h.keys.Reach(r.Context(), tenantID, account.ID)
	if err != nil {
		h.writeError(w, err)
		return
	}
	resp := APIKeyReachResponse{}
	if known {
		resp.VisibleAssets = &n
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// CreateKey handles POST /api/v1/service-accounts/{id}/api-keys
// @Summary Mint an API key for a service account
// @Description The key acts as the service account. Each scope must be held by the caller; at request time the key carries only the scopes the account itself still holds. The plaintext is returned once.
// @Tags service-accounts
// @Accept json
// @Produce json
// @Param id path string true "Service account ID"
// @Param request body CreateAPIKeyRequest true "API key"
// @Success 201 {object} CreateAPIKeyResponse
// @Security BearerAuth
// @Router /service-accounts/{id}/api-keys [post]
func (h *ServiceAccountHandler) CreateKey(w http.ResponseWriter, r *http.Request) {
	if !h.keysAvailable(w) {
		return
	}
	var req CreateAPIKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	}
	importKey := req.Access == string(apikeydom.AccessImport)
	if importKey && !validImportFormat(req.ImportFormat) {
		apierror.BadRequest("Unknown format; use a format name such as ctis or sarif, or mapping:<name>").WriteJSON(w)
		return
	}
	if len(req.Scopes) == 0 && !importKey {
		// A key with no scope can do nothing; refuse rather than mint dead weight.
		// An import key's rights are fixed by the server.
		apierror.BadRequest("Select at least one scope").WriteJSON(w)
		return
	}
	ctx := r.Context()
	account, err := h.service.Get(ctx, middleware.MustGetTenantID(ctx), chi.URLParam(r, "id"))
	if err != nil {
		h.writeError(w, err)
		return
	}
	// An AI agent acts only through the platform, which checks its owners,
	// attestation and preset at every run; a key would bypass that.
	if account.AIAgent {
		h.writeError(w, serviceaccount.ErrAIAgent)
		return
	}
	accountID := account.ID.String()
	tenantID := middleware.MustGetTenantID(ctx)
	result, err := h.keys.Create(ctx, apikey.CreateInput{
		TenantID:           tenantID,
		UserID:             accountID,
		Name:               req.Name,
		Description:        req.Description,
		Scopes:             req.Scopes,
		RateLimit:          req.RateLimit,
		ExpiresInDays:      req.ExpiresInDays,
		CreatedBy:          middleware.GetUserID(ctx),
		Access:             req.Access,
		ImportAssetGroupID: req.ImportAssetGroupID,
		ImportFormat:       req.ImportFormat,
		ForServiceAccount:  true,
		CallerIsAdmin:      middleware.IsAdmin(ctx),
		// Nobody mints a key carrying a scope they do not hold themselves.
		CallerHolds:  func(scope string) bool { return middleware.HasPermission(ctx, scope) },
		AuditContext: apiKeyAuditContext(r, tenantID),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(CreateAPIKeyResponse{APIKeyResponse: toAPIKeyResponse(r.Context(), result.Key), Key: result.Plaintext})
}

// DeleteKey handles DELETE /api/v1/service-accounts/{id}/api-keys/{key_id}
// @Summary Delete a service account's API key
// @Tags service-accounts
// @Param id path string true "Service account ID"
// @Param key_id path string true "API key ID"
// @Success 204
// @Security BearerAuth
// @Router /service-accounts/{id}/api-keys/{key_id} [delete]
func (h *ServiceAccountHandler) DeleteKey(w http.ResponseWriter, r *http.Request) {
	if !h.keysAvailable(w) {
		return
	}
	accountID, ok := h.serviceAccountID(w, r)
	if !ok {
		return
	}
	tenantID := middleware.MustGetTenantID(r.Context())
	// DeleteOwned: a key of anyone other than this account reads as not found.
	if err := h.keys.DeleteOwned(r.Context(), chi.URLParam(r, "key_id"), tenantID, accountID, apiKeyAuditContext(r, tenantID)); err != nil {
		h.writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// validImportFormat reports whether f is an acceptable import format limit:
// empty (any format), mapping:<name>, or a format the importer knows.
func validImportFormat(f string) bool {
	if f == "" {
		return true
	}
	if !apikey.ValidImportFormat(f) {
		return false
	}
	if strings.HasPrefix(f, "mapping:") {
		return true
	}
	return importer.Format(f).IsValid()
}
