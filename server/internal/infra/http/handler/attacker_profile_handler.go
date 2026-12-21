package handler

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/attackerprofile"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/sqlnull"
)

// invalidProfileTypeMsg is returned for a profile_type outside the set the
// attacker_profiles CHECK constraint accepts — sending it to the database
// turned a bad request into a 500.
const invalidProfileTypeMsg = "profile_type must be one of: external_unauth, external_stolen_creds, malicious_insider, supplier_compromise, custom"

// AttackerProfileHandler handles attacker profile CRUD endpoints.
// Uses direct SQL queries for pragmatic speed (no DDD repo layer yet).
type AttackerProfileHandler struct {
	configAuditor
	db     *sql.DB
	logger *logger.Logger
}

// NewAttackerProfileHandler creates a new handler.
func NewAttackerProfileHandler(db *sql.DB, log *logger.Logger) *AttackerProfileHandler {
	return &AttackerProfileHandler{db: db, logger: log}
}

// List lists attacker profiles for the tenant.
func (h *AttackerProfileHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	page, ok := listPage(w, r, 20)
	if !ok {
		return
	}

	var total int64
	err := h.db.QueryRowContext(r.Context(),
		"SELECT COUNT(*) FROM attacker_profiles WHERE tenant_id = $1", tenantID,
	).Scan(&total)
	if err != nil {
		h.logger.Error("attacker profile list count", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	rows, err := h.db.QueryContext(r.Context(),
		`SELECT id, name, profile_type, description, capabilities, assumptions,
		        is_default, created_by, created_at, updated_at
		   FROM attacker_profiles
		  WHERE tenant_id = $1
		  ORDER BY is_default DESC, created_at DESC
		  LIMIT $2 OFFSET $3`,
		tenantID, page.Limit(), page.Offset(),
	)
	if err != nil {
		h.logger.Error("attacker profile list", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	defer rows.Close() //nolint:errcheck

	items := make([]AttackerProfileResponse, 0, pagination.MaxPerPage)
	for rows.Next() {
		p, err := scanAttackerProfile(rows)
		if err != nil {
			h.logger.Error("attacker profile scan", "error", err)
			apierror.InternalServerError("internal error").WriteJSON(w)
			return
		}
		items = append(items, p)
	}
	if err := rows.Err(); err != nil {
		h.logger.Error("attacker profile rows", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	writeJSON(w, http.StatusOK, pagination.NewResult(items, total, page))
}

// Get retrieves a single attacker profile.
func (h *AttackerProfileHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")

	p, err := scanAttackerProfile(h.db.QueryRowContext(r.Context(),
		`SELECT id, name, profile_type, description, capabilities, assumptions,
		        is_default, created_by, created_at, updated_at
		   FROM attacker_profiles
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID, id,
	))
	if err != nil {
		if err == sql.ErrNoRows { //nolint:errorlint
			apierror.NotFound("attacker profile not found").WriteJSON(w)
			return
		}
		h.logger.Error("attacker profile get", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}

	writeJSON(w, http.StatusOK, p)
}

// scanAttackerProfile scans the column list id, name, profile_type,
// description, capabilities, assumptions, is_default, created_by, created_at,
// updated_at. Shared by the profile endpoints and the cycle profile list so
// both return the same shape.
func scanAttackerProfile(scanner ctemRowScanner) (AttackerProfileResponse, error) {
	var p AttackerProfileResponse
	var desc, assumptions, createdBy sql.NullString
	var capabilities []byte
	if err := sqlnull.ScanAsZero(scanner,
		&p.ID, &p.Name, &p.ProfileType, &desc, &capabilities, &assumptions,
		&p.IsDefault, &createdBy, &p.CreatedAt, &p.UpdatedAt,
	); err != nil {
		return p, err
	}
	p.Description = desc.String
	p.Assumptions = assumptions.String
	p.CreatedBy = createdBy.String
	if capabilities != nil {
		_ = json.Unmarshal(capabilities, &p.Capabilities)
	}
	if p.Capabilities == nil {
		p.Capabilities = map[string]any{}
	}
	return p, nil
}

// Create creates a new attacker profile.
func (h *AttackerProfileHandler) Create(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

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

	capJSON, err := json.Marshal(req.Capabilities)
	if err != nil {
		apierror.BadRequest("invalid capabilities JSON").WriteJSON(w)
		return
	}

	var p AttackerProfileResponse
	var desc, assumptions, createdBy sql.NullString
	var capBytes []byte

	err = h.db.QueryRowContext(r.Context(),
		`INSERT INTO attacker_profiles
		        (tenant_id, name, profile_type, description, capabilities, assumptions, is_default, created_by)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 RETURNING id, name, profile_type, description, capabilities, assumptions,
		           is_default, created_by, created_at, updated_at`,
		tenantID, req.Name, req.ProfileType, req.Description, capJSON,
		req.Assumptions, req.IsDefault, nilString(userID),
	).Scan(
		&p.ID, &p.Name, &p.ProfileType, &desc, &capBytes, &assumptions,
		&p.IsDefault, &createdBy, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		h.logger.Error("attacker profile create", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	p.Description = desc.String
	p.Assumptions = assumptions.String
	p.CreatedBy = createdBy.String
	if capBytes != nil {
		_ = json.Unmarshal(capBytes, &p.Capabilities)
	}
	if p.Capabilities == nil {
		p.Capabilities = map[string]any{}
	}

	writeJSON(w, http.StatusCreated, p)
}

// Update updates an existing attacker profile.
func (h *AttackerProfileHandler) Update(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")

	var req CreateAttackerProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if !attackerprofile.ProfileType(req.ProfileType).IsValid() {
		apierror.BadRequest(invalidProfileTypeMsg).WriteJSON(w)
		return
	}
	// A value the profile already holds stays accepted, so an older profile
	// can still be edited without touching that field.
	var storedNetwork, storedCredential sql.NullString
	switch err := h.db.QueryRowContext(r.Context(),
		`SELECT capabilities->>'network_access', capabilities->>'credential_level'
		   FROM attacker_profiles WHERE tenant_id = $1 AND id = $2`, tenantID, id,
	).Scan(&storedNetwork, &storedCredential); {
	case errors.Is(err, sql.ErrNoRows):
		apierror.NotFound("attacker profile not found").WriteJSON(w)
		return
	case err != nil:
		h.logger.Error("attacker profile read", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	keep := map[string]string{
		attackerprofile.CapNetworkAccess:   storedNetwork.String,
		attackerprofile.CapCredentialLevel: storedCredential.String,
	}
	if p := attackerprofile.CheckCapabilityLevels(req.Capabilities, keep); p != nil {
		apierror.BadRequest(p.Message()).WriteJSON(w)
		return
	}

	capJSON, err := json.Marshal(req.Capabilities)
	if err != nil {
		apierror.BadRequest("invalid capabilities JSON").WriteJSON(w)
		return
	}

	var p AttackerProfileResponse
	var desc, assumptions, createdBy sql.NullString
	var capBytes []byte

	err = h.db.QueryRowContext(r.Context(),
		`UPDATE attacker_profiles
		    SET name = $3, profile_type = $4, description = $5, capabilities = $6,
		        assumptions = $7, is_default = $8, updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2
		 RETURNING id, name, profile_type, description, capabilities, assumptions,
		           is_default, created_by, created_at, updated_at`,
		tenantID, id, req.Name, req.ProfileType, req.Description, capJSON,
		req.Assumptions, req.IsDefault,
	).Scan(
		&p.ID, &p.Name, &p.ProfileType, &desc, &capBytes, &assumptions,
		&p.IsDefault, &createdBy, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		if err == sql.ErrNoRows { //nolint:errorlint
			apierror.NotFound("attacker profile not found").WriteJSON(w)
			return
		}
		h.logger.Error("attacker profile update", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	p.Description = desc.String
	p.Assumptions = assumptions.String
	p.CreatedBy = createdBy.String
	if capBytes != nil {
		_ = json.Unmarshal(capBytes, &p.Capabilities)
	}
	if p.Capabilities == nil {
		p.Capabilities = map[string]any{}
	}

	writeJSON(w, http.StatusOK, p)
}

// Delete deletes an attacker profile.
func (h *AttackerProfileHandler) Delete(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	id := chi.URLParam(r, "id")

	// RETURNING gives the stored name of the row this tenant owned.
	var name string
	err := h.db.QueryRowContext(r.Context(),
		"DELETE FROM attacker_profiles WHERE tenant_id = $1 AND id = $2 RETURNING name",
		tenantID, id,
	).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		apierror.NotFound("attacker profile not found").WriteJSON(w)
		return
	}
	if err != nil {
		h.logger.Error("attacker profile delete", "error", err)
		apierror.InternalServerError("internal error").WriteJSON(w)
		return
	}
	h.recordDeleted(r, h.logger, auditdom.ActionAttackerProfileDeleted, auditdom.ResourceTypeAttackerProfile,
		id, name, "Attacker profile deleted")
	w.WriteHeader(http.StatusNoContent)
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
