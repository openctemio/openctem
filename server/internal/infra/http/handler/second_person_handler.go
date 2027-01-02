package handler

// The "second person" settings of an organization
// (server/docs/specs/second-person-settings.md).

import (
	"encoding/json"
	"net/http"

	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// ApprovalChangeAnnouncer tells the approvers about a change of the finding
// approval levels and flags the decisions a raised level puts in question.
type ApprovalChangeAnnouncer func(r *http.Request, tenantID string, before, after *tenantdom.FindingApprovalSettings)

// SetApprovalChangeAnnouncer wires what a level change made here sets off.
func (h *TenantHandler) SetApprovalChangeAnnouncer(a ApprovalChangeAnnouncer) {
	h.announceApprovals = a
}

// GetSecondPersonSettings handles GET /api/v1/organization/settings/second-person.
// @Summary      Get the second person settings
// @Description  Every matter a second person can be asked for: the value in force, the saved choice, a waiting turn-off with its time, who else could decide, open requests, and whether the caller may raise or lower it. A matter the platform does not enforce yet has wired=false and a null value. Needs settings:read. An unreadable setting is an error, never shown as off.
// @Tags         Tenants
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  tenantapp.SecondPersonView
// @Failure      403  {object}  apierror.Error
// @Router       /organization/settings/second-person [get]
func (h *TenantHandler) GetSecondPersonSettings(w http.ResponseWriter, r *http.Request) {
	view, err := h.service.GetSecondPerson(r.Context(), middleware.GetTenantID(r.Context()), h.buildAuditContext(r).ActorID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	writeSecondPerson(w, view)
}

// UpdateSecondPersonSettings handles PATCH /api/v1/organization/settings/second-person.
// @Summary      Change the second person settings
// @Description  One save over any of the matters, sent with the version read. Turning a rule on or raising it is immediate and open to owners and administrators; turning it off or lowering it needs an owner and takes effect 24 hours later; cancel_pending keeps a waiting rule on. Needs settings:write and a recent re-authentication; refused to API keys and AI applications. Each change is audited.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body  body      tenantapp.SecondPersonPatch  true  "Version, changes, waits to cancel"
// @Success      200   {object}  tenantapp.SecondPersonView
// @Failure      400   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Failure      409   {object}  apierror.Error
// @Router       /organization/settings/second-person [patch]
func (h *TenantHandler) UpdateSecondPersonSettings(w http.ResponseWriter, r *http.Request) {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var req tenantapp.SecondPersonPatch
	if err := decoder.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	tenantID := middleware.GetTenantID(r.Context())
	res, err := h.service.UpdateSecondPerson(r.Context(), tenantID, req, h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	if h.announceApprovals != nil && res.ApprovalsBefore != nil && res.ApprovalsAfter != nil {
		h.announceApprovals(r, tenantID, res.ApprovalsBefore, res.ApprovalsAfter)
	}
	writeSecondPerson(w, &res.View)
}

func writeSecondPerson(w http.ResponseWriter, view *tenantapp.SecondPersonView) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(view)
}
