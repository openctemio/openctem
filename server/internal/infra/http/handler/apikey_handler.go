package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/aiperm"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	apikeydom "github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// APIKeyHandler handles HTTP requests for API key management.
type APIKeyHandler struct {
	service   *apikey.Service
	validator *validator.Validator
	logger    *logger.Logger
}

// NewAPIKeyHandler creates a new APIKeyHandler.
func NewAPIKeyHandler(svc *apikey.Service, v *validator.Validator, log *logger.Logger) *APIKeyHandler {
	return &APIKeyHandler{
		service:   svc,
		validator: v,
		logger:    log,
	}
}

// --- Request/Response Types ---

// CreateAPIKeyRequest represents the request to create an API key.
type CreateAPIKeyRequest struct {
	Name          string   `json:"name" validate:"required,min=1,max=255"`
	Description   string   `json:"description" validate:"max=1000"`
	Scopes        []string `json:"scopes" validate:"max=50"`
	RateLimit     int      `json:"rate_limit" validate:"min=0,max=100000"`
	ExpiresInDays int      `json:"expires_in_days" validate:"required,min=1,max=365"`
	// Access is "read" (default) or "import". Only a service account's key
	// can be "import": it may only send finding uploads and read their
	// result, carries fixed rights (send no scopes), and only an owner or
	// administrator creates one.
	Access string `json:"access,omitempty" validate:"omitempty,oneof=read import"`
	// ImportAssetGroupID optionally limits an import key to the assets of
	// one asset group.
	ImportAssetGroupID string `json:"import_asset_group_id,omitempty" validate:"omitempty,uuid"`
	// ImportFormat optionally limits an import key to one upload format (a
	// format name such as ctis or sarif, or mapping:<name>).
	ImportFormat string `json:"import_format,omitempty" validate:"max=200"`
}

// APIKeyResponse represents an API key in the response.
type APIKeyResponse struct {
	ID          string     `json:"id"`
	TenantID    string     `json:"tenant_id"`
	UserID      string     `json:"user_id,omitempty"`
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	KeyPrefix   string     `json:"key_prefix"`
	Scopes      []string   `json:"scopes"`
	RateLimit   int        `json:"rate_limit"`
	Status      string     `json:"status"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	LastUsedIP  string     `json:"last_used_ip,omitempty"`
	UseCount    int64      `json:"use_count"`
	CreatedBy   string     `json:"created_by,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	RevokedBy   string     `json:"revoked_by,omitempty"`
	// ExceedsOrgMax: an active key minted for longer than the organization's
	// current maximum lifetime (it keeps its expiry; rotate it sooner).
	ExceedsOrgMax bool `json:"exceeds_org_max,omitempty"`
	// OwnerName and OwnerKind ("person" or "service") describe the identity
	// the key belongs to; set by the list only.
	OwnerName string `json:"owner_name,omitempty"`
	OwnerKind string `json:"owner_kind,omitempty"`
	// VisibleAssets is how many assets the key reads now: those of its owner's
	// teams, never an administrator's full view. Set by the list for active
	// keys that read; absent when not known.
	VisibleAssets *int `json:"visible_assets,omitempty"`
	// Access is "read" (read-only) or "import" (finding uploads only).
	Access string `json:"access"`
	// ImportAssetGroupID and ImportFormat are an import key's limits.
	ImportAssetGroupID string `json:"import_asset_group_id,omitempty"`
	ImportFormat       string `json:"import_format,omitempty"`
}

// CreateAPIKeyResponse includes the plaintext key (only shown once).
type CreateAPIKeyResponse struct {
	APIKeyResponse
	Key string `json:"key"` // Plaintext key, shown only once
}

// --- Handlers ---

// Create handles POST /api/v1/api-keys
func (h *APIKeyHandler) Create(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req CreateAPIKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	req.Scopes = aiperm.CanonicalAll(req.Scopes)
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := apikey.CreateInput{
		TenantID:      tenantID,
		UserID:        userID,
		Name:          req.Name,
		Description:   req.Description,
		Scopes:        req.Scopes,
		RateLimit:     req.RateLimit,
		ExpiresInDays: req.ExpiresInDays,
		CreatedBy:     userID,
		// Passed through so that asking for an import key here is refused
		// (only a service account's key can be one), never silently read-only.
		Access:             req.Access,
		ImportAssetGroupID: req.ImportAssetGroupID,
		ImportFormat:       req.ImportFormat,
		// A key may only carry scopes its creator holds (owner/admin bypass
		// via the same HasPermission check the route gates use).
		CallerHolds: func(scope string) bool {
			return permission.Covers(func(p string) bool { return middleware.HasPermission(r.Context(), p) }, scope)
		},
		AuditContext: apiKeyAuditContext(r, tenantID),
	}

	result, err := h.service.Create(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	resp := CreateAPIKeyResponse{
		APIKeyResponse: toAPIKeyResponse(r.Context(), result.Key),
		Key:            result.Plaintext,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

// orgMaxLifetime is the organization's maximum key lifetime in days, 0 when
// it cannot be read (no key is flagged then; creation still fails closed).
func (h *APIKeyHandler) orgMaxLifetime(r *http.Request, tenantID string) int {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return 0
	}
	n, err := h.service.MaxLifetimeDays(r.Context(), tid)
	if err != nil {
		h.logger.Warn("api keys: read the organization's maximum lifetime", "error", logger.SanitizeError(err))
		return 0
	}
	return n
}

// exceedsLifetime reports an active key minted for longer than maxDays (a
// key minted before the organization lowered its maximum), including a key
// with no expiry at all, which outlives any maximum.
func exceedsLifetime(key *apikeydom.APIKey, maxDays int) bool {
	if maxDays <= 0 || key == nil || key.EffectiveStatus(time.Now()) != apikeydom.StatusActive {
		return false
	}
	if key.ExpiresAt() == nil {
		return true
	}
	return key.ExpiresAt().Sub(key.CreatedAt()) > time.Duration(maxDays)*24*time.Hour+time.Minute
}

// ownKeysOnly returns the user whose keys the caller may see, or "" when the
// caller is an organization owner/admin and may see every key of the
// organization. Members and viewers see only their own keys: the list shows
// other people's key names, scopes and last-used IPs (owner decision
// 2026-10-02). ok is false when the caller has no user identity at all.
func ownKeysOnly(r *http.Request) (userID string, ok bool) {
	if middleware.IsAdmin(r.Context()) {
		return "", true
	}
	userID = middleware.GetUserID(r.Context())
	return userID, userID != ""
}

// List handles GET /api/v1/api-keys
func (h *APIKeyHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	ownerFilter, ok := ownKeysOnly(r)
	if !ok {
		apierror.Forbidden("Insufficient permissions").WriteJSON(w)
		return
	}

	query := r.URL.Query()
	paging, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	// owner=me lists the caller's own keys, owner=service_accounts the keys of
	// service accounts. A caller who sees only their own keys never gets more
	// than that: the filters only narrow.
	userID, ownerKind := ownerFilter, ""
	switch query.Get("owner") {
	case "":
	case "me":
		userID = middleware.GetUserID(r.Context())
		if userID == "" || (ownerFilter != "" && userID != ownerFilter) {
			apierror.BadRequest("owner=me needs a signed-in user").WriteJSON(w)
			return
		}
	case "service_accounts":
		ownerKind = apikeydom.OwnerService
	default:
		apierror.BadRequest("owner must be me or service_accounts").WriteJSON(w)
		return
	}
	input := apikey.ListInput{
		TenantID:  tenantID,
		UserID:    userID,
		OwnerKind: ownerKind,
		Status:    query.Get("status"),
		Search:    query.Get("search"),
		Page:      paging.Page,
		PerPage:   paging.PerPage,
		SortBy:    query.Get("sort"),
		SortOrder: query.Get("order"),
	}

	result, err := h.service.List(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	maxDays := h.orgMaxLifetime(r, tenantID)
	reach := h.reachOf(r.Context(), tenantID, result.Data)
	data := make([]APIKeyResponse, len(result.Data))
	for i, key := range result.Data {
		data[i] = toAPIKeyResponse(r.Context(), key)
		data[i].ExceedsOrgMax = exceedsLifetime(key, maxDays)
		if o, ok := result.Owners[key.ID()]; ok {
			data[i].OwnerName, data[i].OwnerKind = o.Name, o.Kind
		}
		if n, ok := reach[key.ID()]; ok {
			data[i].VisibleAssets = &n
		}
	}

	response := ListResponse[APIKeyResponse]{
		Data:       data,
		Total:      result.Total,
		Page:       result.Page,
		PerPage:    result.PerPage,
		TotalPages: result.TotalPages,
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

// reachOf counts what the listed keys read. The count explains a key, so a
// failed read leaves it out instead of failing the list.
func (h *APIKeyHandler) reachOf(ctx context.Context, tenantID string, keys []*apikeydom.APIKey) map[shared.ID]int {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil
	}
	reach, err := h.service.ReachOf(ctx, tid, keys)
	if err != nil {
		h.logger.Warn("api keys: count the assets keys read", "error", logger.SanitizeError(err))
		return nil
	}
	return reach
}

// APIKeyReachResponse is what a new key of the caller would read.
type APIKeyReachResponse struct {
	// VisibleAssets is absent when the count is not known.
	VisibleAssets *int `json:"visible_assets,omitempty"`
}

// Reach handles GET /api/v1/api-keys/reach
// @Summary      Assets a new API key of mine would read
// @Description  Counts the assets of the caller's teams, direct grants and ownership. A key never gets an administrator's full view.
// @Tags         API Keys
// @Produce      json
// @Success      200  {object}  APIKeyReachResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /api-keys/reach [get]
func (h *APIKeyHandler) Reach(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := middleware.GetTenantIDFromContext(r.Context())
	userID, err := shared.IDFromString(middleware.GetUserID(r.Context()))
	if !ok || err != nil {
		apierror.Forbidden("Insufficient permissions").WriteJSON(w)
		return
	}
	n, known, err := h.service.Reach(r.Context(), tenantID, userID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	resp := APIKeyReachResponse{}
	if known {
		resp.VisibleAssets = &n
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// Get handles GET /api/v1/api-keys/{id}
func (h *APIKeyHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")

	ownerFilter, ok := ownKeysOnly(r)
	if !ok {
		apierror.Forbidden("Insufficient permissions").WriteJSON(w)
		return
	}

	key, err := h.service.Get(r.Context(), id, tenantID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	// Someone else's key reads as not found, so a member cannot probe ids.
	if ownerFilter != "" && (key.UserID() == nil || key.UserID().String() != ownerFilter) {
		apierror.NotFound("API key").WriteJSON(w)
		return
	}

	resp := toAPIKeyResponse(r.Context(), key)
	resp.ExceedsOrgMax = exceedsLifetime(key, h.orgMaxLifetime(r, tenantID))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// Revoke handles POST /api/v1/api-keys/{id}/revoke
func (h *APIKeyHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())
	id := chi.URLParam(r, "id")

	// Members revoke only their own keys; owners and administrators any key
	// of the organization (the same rule as List and Get).
	ownerFilter, ok := ownKeysOnly(r)
	if !ok {
		apierror.Forbidden("Insufficient permissions").WriteJSON(w)
		return
	}

	input := apikey.RevokeInput{
		ID:           id,
		TenantID:     tenantID,
		RevokedBy:    userID,
		OwnerID:      ownerFilter,
		AuditContext: apiKeyAuditContext(r, tenantID),
	}

	key, err := h.service.Revoke(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(toAPIKeyResponse(r.Context(), key))
}

// Delete handles DELETE /api/v1/api-keys/{id}
func (h *APIKeyHandler) Delete(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")

	ownerFilter, ok := ownKeysOnly(r)
	if !ok {
		apierror.Forbidden("Insufficient permissions").WriteJSON(w)
		return
	}
	if err := h.service.DeleteOwned(r.Context(), id, tenantID, ownerFilter, apiKeyAuditContext(r, tenantID)); err != nil {
		h.handleServiceError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// --- Helpers ---

// apiKeyAuditContext attributes an API-key lifecycle event to the caller.
func apiKeyAuditContext(r *http.Request, tenantID string) *audit.AuditContext {
	return &audit.AuditContext{
		TenantID:   tenantID,
		ActorID:    middleware.GetUserID(r.Context()),
		ActorEmail: auditActorEmail(r.Context()),
		ActorIP:    middleware.ClientIP(r),
		UserAgent:  r.UserAgent(),
		RequestID:  middleware.GetRequestID(r.Context()),
	}
}

// toAPIKeyResponse renders a key. The last-used IP is shown to owners and
// administrators only: it tells where a credential is used from, which a
// member or viewer has no business reading (owner decision 2026-10-02).
func toAPIKeyResponse(ctx context.Context, k *apikeydom.APIKey) APIKeyResponse {
	resp := APIKeyResponse{
		ID:          k.ID().String(),
		TenantID:    k.TenantID().String(),
		Name:        k.Name(),
		Description: k.Description(),
		KeyPrefix:   k.KeyPrefix(),
		Scopes:      k.Scopes(),
		RateLimit:   k.RateLimit(),
		Status:      string(k.EffectiveStatus(time.Now())),
		ExpiresAt:   k.ExpiresAt(),
		LastUsedAt:  k.LastUsedAt(),
		UseCount:    k.UseCount(),
		CreatedAt:   k.CreatedAt(),
		UpdatedAt:   k.UpdatedAt(),
		RevokedAt:   k.RevokedAt(),
		Access:      string(k.Access()),
	}
	if g := k.ImportAssetGroupID(); g != nil {
		resp.ImportAssetGroupID = g.String()
	}
	resp.ImportFormat = k.ImportFormat()

	if middleware.IsAdmin(ctx) {
		resp.LastUsedIP = k.LastUsedIP()
	}

	if k.UserID() != nil {
		resp.UserID = k.UserID().String()
	}
	if k.CreatedBy() != nil {
		resp.CreatedBy = k.CreatedBy().String()
	}
	if k.RevokedBy() != nil {
		resp.RevokedBy = k.RevokedBy().String()
	}

	return resp
}

func (h *APIKeyHandler) handleValidationError(w http.ResponseWriter, err error) {
	var validationErrors validator.ValidationErrors
	if errors.As(err, &validationErrors) {
		apiErrors := make([]apierror.ValidationError, len(validationErrors))
		for i, ve := range validationErrors {
			apiErrors[i] = apierror.ValidationError{
				Field:   ve.Field,
				Message: ve.Message,
			}
		}
		apierror.ValidationFailed("Validation failed", apiErrors).WriteJSON(w)
		return
	}
	apierror.BadRequest("Validation error").WriteJSON(w)
}

func (h *APIKeyHandler) handleServiceError(w http.ResponseWriter, err error) {
	if WriteLimitError(w, err) {
		return
	}
	switch {
	case errors.Is(err, apikeydom.ErrAPIKeyNotFound):
		apierror.NotFound("API key").WriteJSON(w)
	case errors.Is(err, apikeydom.ErrAPIKeyNameExists):
		apierror.Conflict("API key name already exists").WriteJSON(w)
	case errors.Is(err, apikey.ErrScopeNotHeld):
		apierror.Forbidden("Cannot grant a scope you do not hold").WriteJSON(w)
	case errors.Is(err, audit.ErrNotRecorded):
		apierror.ServiceUnavailable("The key was not created: it could not be audited").WriteJSON(w)
	case shared.IsValidation(err):
		apierror.BadRequest(err.Error()).WriteJSON(w)
	default:
		h.logger.Error("api key service error", "error", logger.SanitizeError(err))
		apierror.InternalServerError("Internal server error").WriteJSON(w)
	}
}
