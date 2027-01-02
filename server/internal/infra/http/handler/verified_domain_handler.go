package handler

import (
	"encoding/json"
	"errors"
	"net/http"

	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/auth/domainverify"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/verifieddomain"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// VerifiedDomainHandler handles tenant-scoped domain-ownership verification.
type VerifiedDomainHandler struct {
	service *domainverify.Service
	audit   *auditsvc.AuditService
	logger  *logger.Logger
	changes *auth.SSOChangeService
}

// SetAuditService records verified-domain changes in the organization's audit
// log.
func (h *VerifiedDomainHandler) SetAuditService(svc *auditsvc.AuditService) {
	h.audit = svc
}

func domainAuditEvent(action audit.Action, vd *verifieddomain.VerifiedDomain, message string) auditsvc.AuditEvent {
	return auditsvc.NewSuccessEvent(action, audit.ResourceTypeVerifiedDomain, vd.ID().String()).
		WithResourceName(vd.Domain()).
		WithMessage(message).
		WithMetadata("domain", vd.Domain()).
		WithMetadata("status", string(vd.Status()))
}

// NewVerifiedDomainHandler creates a new VerifiedDomainHandler.
func NewVerifiedDomainHandler(service *domainverify.Service, log *logger.Logger) *VerifiedDomainHandler {
	return &VerifiedDomainHandler{
		service: service,
		logger:  log.With("handler", "verified-domain"),
	}
}

// AddDomainRequest is the request body for adding a domain to verify.
type AddDomainRequest struct {
	Domain string `json:"domain" validate:"required,max=253"`
}

// VerifiedDomainResponse is the JSON representation of a verified-domain row.
type VerifiedDomainResponse struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
	Status string `json:"status"`
	// Purpose: sso (admits SSO JIT and SCIM users) or easm (the organization
	// verified it itself for attack-surface management; admits nobody).
	// Adding an easm domain here makes it sso.
	Purpose string `json:"purpose"`
	// ClaimConflict: another organization also held this domain verified for
	// SSO when domain claims became exclusive. Both keep working until a
	// platform administrator removes one of the claims.
	ClaimConflict bool                   `json:"claim_conflict"`
	Instructions  domainverify.TXTRecord `json:"instructions"`
	// JITEnabled: SSO admits new people on this domain.
	JITEnabled bool `json:"jit_enabled"`
	// JITRole: the role they get (viewer or member); empty uses the
	// identity provider's default.
	JITRole       rolekey.Key `json:"jit_role,omitempty" swaggertype:"string"`
	VerifiedAt    *string     `json:"verified_at,omitempty"`
	LastCheckedAt *string     `json:"last_checked_at,omitempty"`
	CreatedAt     string      `json:"created_at"`
	UpdatedAt     string      `json:"updated_at"`
}

// AddDomain adds a domain and returns the DNS TXT record to publish.
// POST /api/v1/settings/verified-domains
// @Summary Add a domain to verify for an organization
// @Description Platform admin console: runs against the organization in the path.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/verified-domains [post]
func (h *VerifiedDomainHandler) AddDomain(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenantID(w, r)
	if !ok {
		return
	}

	limitBody(w, r)
	var req AddDomainRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if req.Domain == "" {
		apierror.BadRequest("domain is required").WriteJSON(w)
		return
	}

	vd, txt, err := h.service.AddDomain(r.Context(), tenantID, req.Domain)
	if err != nil {
		h.handleError(w, err)
		return
	}
	logOrgSSOEvent(r.Context(), h.audit, h.logger, r, domainAuditEvent(audit.ActionSSOVerifiedDomainAdded, vd,
		"Domain '"+vd.Domain()+"' added for verification"))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(toVerifiedDomainResponse(vd, txt))
}

// List lists the tenant's verified domains.
// GET /api/v1/settings/verified-domains
// @Summary List an organization's verified domains
// @Description Platform admin console: runs against the organization in the path.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/verified-domains [get]
func (h *VerifiedDomainHandler) List(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenantID(w, r)
	if !ok {
		return
	}

	domains, err := h.service.List(r.Context(), tenantID)
	if err != nil {
		h.handleError(w, err)
		return
	}

	result := make([]VerifiedDomainResponse, 0, len(domains))
	for _, vd := range domains {
		txt := domainverify.Instructions(vd.Domain(), vd.VerificationToken())
		result = append(result, toVerifiedDomainResponse(vd, txt))
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"verified_domains": result})
}

// Verify runs verification for a domain now.
// POST /api/v1/settings/verified-domains/{id}/verify
// @Summary Verify an organization's domain via DNS
// @Description Platform admin console: runs against the organization in the path.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Param id path string true "Domain ID"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/verified-domains/{id}/verify [post]
func (h *VerifiedDomainHandler) Verify(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenantID(w, r)
	if !ok {
		return
	}
	id, ok := h.pathID(w, r)
	if !ok {
		return
	}

	vd, err := h.service.VerifyByID(r.Context(), tenantID, id)
	if err != nil {
		h.handleError(w, err)
		return
	}
	// Only a successful verification changes trust (SSO JIT and allowed
	// domains rely on it); a check that did not find the record is not logged.
	if vd.IsVerified() {
		logOrgSSOEvent(r.Context(), h.audit, h.logger, r, domainAuditEvent(audit.ActionSSOVerifiedDomainVerified, vd,
			"Domain '"+vd.Domain()+"' verified"))
	}

	txt := domainverify.Instructions(vd.Domain(), vd.VerificationToken())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(toVerifiedDomainResponse(vd, txt))
}

// Delete removes a verified domain.
// DELETE /api/v1/settings/verified-domains/{id}
// @Summary Delete an organization's verified domain
// @Description Platform admin console: runs against the organization in the path.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Param id path string true "Domain ID"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/verified-domains/{id} [delete]
func (h *VerifiedDomainHandler) Delete(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenantID(w, r)
	if !ok {
		return
	}
	id, ok := h.pathID(w, r)
	if !ok {
		return
	}

	// Look it up first so the audit entry can name what was removed.
	var removed *verifieddomain.VerifiedDomain
	if all, lerr := h.service.List(r.Context(), tenantID); lerr == nil {
		for _, d := range all {
			if d.ID() == id {
				removed = d
				break
			}
		}
	}
	if err := h.service.Delete(r.Context(), tenantID, id); err != nil {
		h.handleError(w, err)
		return
	}
	if removed != nil {
		logOrgSSOEvent(r.Context(), h.audit, h.logger, r, domainAuditEvent(audit.ActionSSOVerifiedDomainDeleted, removed,
			"Domain '"+removed.Domain()+"' removed"))
	} else {
		logOrgSSOEvent(r.Context(), h.audit, h.logger, r, auditsvc.NewSuccessEvent(audit.ActionSSOVerifiedDomainDeleted, audit.ResourceTypeVerifiedDomain, id.String()).
			WithMessage("Verified domain removed"))
	}
	w.WriteHeader(http.StatusNoContent)
}

// tenantID extracts and parses the JWT-scoped tenant id.
func (h *VerifiedDomainHandler) tenantID(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	tid, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil {
		apierror.BadRequest("invalid tenant context").WriteJSON(w)
		return shared.ID{}, false
	}
	return tid, true
}

// pathID extracts and parses the {id} path value.
func (h *VerifiedDomainHandler) pathID(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	id, err := shared.IDFromString(r.PathValue("id"))
	if err != nil {
		apierror.BadRequest("invalid id").WriteJSON(w)
		return shared.ID{}, false
	}
	return id, true
}

func (h *VerifiedDomainHandler) handleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, verifieddomain.ErrNotFound):
		apierror.NotFound("Domain not found").WriteJSON(w)
	case errors.Is(err, verifieddomain.ErrDomainClaimed):
		apierror.Conflict("This domain is verified by another organization. A claim can move only 7 days after that organization's DNS proof lapses.").WriteJSON(w)
	case errors.Is(err, verifieddomain.ErrAlreadyExists):
		apierror.Conflict("Domain already added for this organization").WriteJSON(w)
	case errors.Is(err, verifieddomain.ErrBlockedDomain):
		apierror.BadRequest("This is a shared/public email domain and cannot be verified").WriteJSON(w)
	case errors.Is(err, verifieddomain.ErrInvalidDomain), errors.Is(err, shared.ErrValidation):
		apierror.BadRequest("Invalid domain").WriteJSON(w)
	default:
		h.logger.Error("verified domain error", "error", err)
		apierror.InternalServerError("An internal error occurred").WriteJSON(w)
	}
}

func toVerifiedDomainResponse(vd *verifieddomain.VerifiedDomain, txt domainverify.TXTRecord) VerifiedDomainResponse {
	const layout = "2006-01-02T15:04:05Z"
	resp := VerifiedDomainResponse{
		ID:            vd.ID().String(),
		Domain:        vd.Domain(),
		Status:        string(vd.Status()),
		Purpose:       string(vd.Purpose()),
		ClaimConflict: vd.ClaimConflict(),
		Instructions:  txt,
		JITEnabled:    jitOn(vd),
		JITRole:       rolekey.Key(jitRoleOf(vd)),
		CreatedAt:     vd.CreatedAt().Format(layout),
		UpdatedAt:     vd.UpdatedAt().Format(layout),
	}
	if t := vd.VerifiedAt(); t != nil {
		s := t.Format(layout)
		resp.VerifiedAt = &s
	}
	if t := vd.LastCheckedAt(); t != nil {
		s := t.Format(layout)
		resp.LastCheckedAt = &s
	}
	return resp
}

func jitOn(vd *verifieddomain.VerifiedDomain) bool {
	on, _ := vd.JIT()
	return on
}

func jitRoleOf(vd *verifieddomain.VerifiedDomain) string {
	_, role := vd.JIT()
	return role
}

// UpdateDomainJITRequest sets a domain's just-in-time provisioning.
type UpdateDomainJITRequest struct {
	JITEnabled bool        `json:"jit_enabled"`
	JITRole    rolekey.Key `json:"jit_role" swaggertype:"string"`
}

// UpdateJIT sets whether SSO admits new people on the domain and with which
// role (viewer or member; administrators are never provisioned).
// @Summary Set a verified domain's just-in-time provisioning
// @Description Platform admin console: per-domain JIT for an organization with several SSO domains.
// @Tags Admin Organization SSO
// @Accept json
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Param id path string true "Domain ID"
// @Param body body UpdateDomainJITRequest true "JIT settings"
// @Success 200 {object} VerifiedDomainResponse
// @Success 202 {object} SSOChangeResponse "Raising provisioning waits for an owner's approval"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/verified-domains/{id} [patch]
func (h *VerifiedDomainHandler) UpdateJIT(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := h.tenantID(w, r)
	if !ok {
		return
	}
	id, ok := h.pathID(w, r)
	if !ok {
		return
	}
	var req UpdateDomainJITRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	// Raising provisioning from the admin console waits for an owner of the
	// organization (RFC-058); lowering it applies at once. Fail closed when
	// the approval service is missing.
	by := ssoChangeRequester(r)
	if by == nil || h.changes == nil {
		writeSSOChangeApprovalUnavailable(w)
		return
	}
	res, vd, err := h.changes.SubmitDomainJIT(r.Context(), tenantID, id, req.JITEnabled, string(req.JITRole), *by)
	if err != nil {
		h.handleError(w, err)
		return
	}
	if !res.Applied {
		writeSSOChangePending(w, r, h.audit, h.logger, res.Change)
		return
	}
	logOrgSSOEvent(r.Context(), h.audit, h.logger, r, domainAuditEvent(audit.ActionSSOVerifiedDomainJITChanged, vd,
		"Just-in-time provisioning of domain '"+vd.Domain()+"' changed").
		WithMetadata("jit_enabled", req.JITEnabled).WithMetadata("jit_role", rolekey.Shown(string(req.JITRole))))
	txt := domainverify.Instructions(vd.Domain(), vd.VerificationToken())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(toVerifiedDomainResponse(vd, txt))
}

// SetChangeApproval wires the owner approval of provisioning raises (RFC-058).
func (h *VerifiedDomainHandler) SetChangeApproval(svc *auth.SSOChangeService) { h.changes = svc }
