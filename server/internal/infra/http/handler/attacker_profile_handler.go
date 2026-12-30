package handler

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/attackerprofile"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// invalidProfileTypeMsg is returned for a profile_type outside the set the
// attacker_profiles CHECK constraint accepts — sending it to the database
// turned a bad request into a 500.
const invalidProfileTypeMsg = "profile_type must be one of: external_unauth, external_stolen_creds, malicious_insider, supplier_compromise, custom"

// AttackerProfileHandler handles attacker profile CRUD endpoints. The SQL
// lives in the repository; the handler validates, maps errors and audits.
type AttackerProfileHandler struct {
	configAuditor
	repo   attackerprofile.Repository
	logger *logger.Logger
}

// NewAttackerProfileHandler creates a new handler.
func NewAttackerProfileHandler(repo attackerprofile.Repository, log *logger.Logger) *AttackerProfileHandler {
	return &AttackerProfileHandler{repo: repo, logger: log}
}

// List lists attacker profiles for the tenant.
func (h *AttackerProfileHandler) List(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(w, r)
	if !ok {
		return
	}
	page, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	records, total, err := h.repo.List(r.Context(), tid, page.Limit(), page.Offset())
	if err != nil {
		h.logger.Error("attacker profile list", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	items := make([]AttackerProfileResponse, 0, len(records))
	for _, rec := range records {
		items = append(items, attackerProfileResponse(rec))
	}
	writeJSON(w, http.StatusOK, pagination.NewResult(items, total, page))
}

// Get retrieves a single attacker profile.
func (h *AttackerProfileHandler) Get(w http.ResponseWriter, r *http.Request) {
	tid, id, ok := h.tenantAndID(w, r)
	if !ok {
		return
	}
	rec, err := h.repo.Get(r.Context(), tid, id)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "attacker profile")
		return
	}
	writeJSON(w, http.StatusOK, attackerProfileResponse(rec))
}

// Create creates a new attacker profile.
func (h *AttackerProfileHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req CreateAttackerProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if req.Name == "" {
		apierror.BadRequest("name is required").WriteJSON(w)
		return
	}
	if !attackerprofile.ProfileType(req.ProfileType).IsValid() {
		apierror.BadRequest(invalidProfileTypeMsg).WriteJSON(w)
		return
	}
	if p := attackerprofile.CheckCapabilityLevels(req.Capabilities, nil); p != nil {
		apierror.BadRequest(p.Message()).WriteJSON(w)
		return
	}
	tid, ok := h.tenant(w, r)
	if !ok {
		return
	}
	var createdBy *shared.ID
	if uid, err := shared.IDFromString(middleware.GetUserID(r.Context())); err == nil {
		createdBy = &uid
	}

	rec, err := h.repo.Create(r.Context(), tid, createdBy, req.input())
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "attacker profile")
		return
	}
	writeJSON(w, http.StatusCreated, attackerProfileResponse(rec))
}

// Update updates an existing attacker profile.
func (h *AttackerProfileHandler) Update(w http.ResponseWriter, r *http.Request) {
	var req CreateAttackerProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if !attackerprofile.ProfileType(req.ProfileType).IsValid() {
		apierror.BadRequest(invalidProfileTypeMsg).WriteJSON(w)
		return
	}
	tid, id, ok := h.tenantAndID(w, r)
	if !ok {
		return
	}
	// A value the profile already holds stays accepted, so an older profile
	// can still be edited without touching that field.
	keep, err := h.repo.StoredLevels(r.Context(), tid, id)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "attacker profile")
		return
	}
	if p := attackerprofile.CheckCapabilityLevels(req.Capabilities, keep); p != nil {
		apierror.BadRequest(p.Message()).WriteJSON(w)
		return
	}

	rec, err := h.repo.Update(r.Context(), tid, id, req.input())
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "attacker profile")
		return
	}
	writeJSON(w, http.StatusOK, attackerProfileResponse(rec))
}

// Delete deletes an attacker profile.
func (h *AttackerProfileHandler) Delete(w http.ResponseWriter, r *http.Request) {
	tid, id, ok := h.tenantAndID(w, r)
	if !ok {
		return
	}
	// The repository returns the stored name of the row this tenant owned.
	name, err := h.repo.Delete(r.Context(), tid, id)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "attacker profile")
		return
	}
	h.recordDeleted(r, h.logger, auditdom.ActionAttackerProfileDeleted, auditdom.ResourceTypeAttackerProfile,
		id.String(), name, "Attacker profile deleted")
	w.WriteHeader(http.StatusNoContent)
}

// tenant parses the authenticated tenant. A malformed one is unexpected at
// this layer and answers 500.
func (h *AttackerProfileHandler) tenant(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	tid, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.InternalServerError("internal error").WriteJSON(w)
		return shared.ID{}, false
	}
	return tid, true
}

// tenantAndID parses the tenant and the profile id in the path. A malformed
// profile id is a 404, like an unknown one.
func (h *AttackerProfileHandler) tenantAndID(w http.ResponseWriter, r *http.Request) (shared.ID, shared.ID, bool) {
	tid, ok := h.tenant(w, r)
	if !ok {
		return shared.ID{}, shared.ID{}, false
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("attacker profile not found").WriteJSON(w)
		return shared.ID{}, shared.ID{}, false
	}
	return tid, id, true
}

// attackerProfileResponse is the API shape of a stored profile.
func attackerProfileResponse(rec attackerprofile.Record) AttackerProfileResponse {
	return AttackerProfileResponse{
		ID: rec.ID, Name: rec.Name, ProfileType: rec.ProfileType, Description: rec.Description,
		Capabilities: rec.Capabilities, Assumptions: rec.Assumptions, IsDefault: rec.IsDefault,
		CreatedBy: rec.CreatedBy, CreatedAt: rec.CreatedAt, UpdatedAt: rec.UpdatedAt,
	}
}

// ─── Request/Response Types ───

// CreateAttackerProfileRequest is the request body for creating/updating an attacker profile.
type CreateAttackerProfileRequest struct {
	Name         string         `json:"name"`
	ProfileType  string         `json:"profile_type"`
	Description  string         `json:"description"`
	Capabilities map[string]any `json:"capabilities"`
	Assumptions  string         `json:"assumptions"`
	IsDefault    bool           `json:"is_default"`
}

func (req CreateAttackerProfileRequest) input() attackerprofile.Input {
	return attackerprofile.Input{
		Name: req.Name, ProfileType: req.ProfileType, Description: req.Description,
		Capabilities: req.Capabilities, Assumptions: req.Assumptions, IsDefault: req.IsDefault,
	}
}

// AttackerProfileResponse is the JSON response for an attacker profile.
type AttackerProfileResponse struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	ProfileType  string         `json:"profile_type"`
	Description  string         `json:"description"`
	Capabilities map[string]any `json:"capabilities"`
	Assumptions  string         `json:"assumptions,omitempty"`
	IsDefault    bool           `json:"is_default"`
	CreatedBy    string         `json:"created_by,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}
