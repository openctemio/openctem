package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ConfirmConnectorScopeRequest confirms the connector the caller saw.
type ConfirmConnectorScopeRequest struct {
	// ScopeHeldAt is scope_held_at as last read. A connector changed since
	// then has another one and is not confirmed (409 CONNECTOR_CHANGED).
	ScopeHeldAt time.Time `json:"scope_held_at"`
}

// ConfirmConnectorScope handles POST /api/v1/integrations/{id}/scope/approve
// @Summary      Confirm what a connector adds to scope
// @Description  What a Tenable.sc connector syncs is not added to scope while scope_held_at is set: a member without access to all assets created the connector, or changed its address, credentials or filters. Somebody with access to all assets confirms it once; the next sync is a full one and adds what waited. Needs integrations:manage, access to all assets (403 CONNECTOR_NEEDS_FULL_ACCESS) and step-up. Audited.
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id       path      string                        true  "Integration ID"  format(uuid)
// @Param        request  body      ConfirmConnectorScopeRequest  true  "The connector as last read"
// @Success      200  {object}  IntegrationResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /integrations/{id}/scope/approve [post]
func (h *IntegrationHandler) ConfirmConnectorScope(w http.ResponseWriter, r *http.Request) {
	tid, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("Invalid tenant").WriteJSON(w)
		return
	}
	iid, err := shared.IDFromString(r.PathValue("id"))
	if err != nil {
		apierror.BadRequest("Invalid integration ID").WriteJSON(w)
		return
	}
	var req ConfirmConnectorScopeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	intg, err := h.service.ConfirmConnectorScope(r.Context(), tid, iid, req.ScopeHeldAt)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	resp := toIntegrationResponse(intg)
	h.auditConnectorScope(r, resp, &req.ScopeHeldAt)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// auditConnectorScope records that a connector was held or confirmed, when
// before and after differ in that.
func (h *IntegrationHandler) auditConnectorScope(r *http.Request, after IntegrationResponse, before *time.Time) {
	held := after.ScopeHeldAt != nil
	if held == (before != nil) {
		return
	}
	message, change := fmt.Sprintf("What the connector %q syncs may be added to scope", after.Name), "connector_scope_confirmed"
	if held {
		message, change = fmt.Sprintf("What the connector %q syncs waits: somebody with access to all assets has to confirm it", after.Name), "connector_scope_held"
	}
	h.auditIntegration(r, auditdom.ActionIntegrationUpdated, after.ID, after.Name,
		map[string]any{"scope_held": before != nil}, map[string]any{"scope_held": held},
		auditdom.SeverityMedium, message, map[string]any{"change": change})
}

// withConfirmAccess says on held connectors whether the caller may confirm
// them, permissions aside, and tells those who manage connectors who can.
func (h *IntegrationHandler) withConfirmAccess(r *http.Request, items ...*IntegrationResponse) {
	// A copy: `items` is the caller's own slice, and DeleteFunc clears its tail.
	items = slices.DeleteFunc(slices.Clone(items), func(it *IntegrationResponse) bool { return it.ScopeHeldAt == nil })
	if len(items) == 0 {
		return
	}
	ctx := r.Context()
	tid, err := shared.IDFromString(middleware.MustGetTenantID(ctx))
	if err != nil {
		return
	}
	may, err := h.service.SeesAllAssets(ctx, tid)
	if err != nil {
		h.logger.Warn("connector access", "error", logger.SanitizeError(err))
		may = false
	}
	var names []string
	if middleware.HasPermission(ctx, permission.IntegrationsManage.String()) {
		if names, err = h.service.ConnectorConfirmers(ctx, tid); err != nil {
			h.logger.Warn("connector confirmers", "error", logger.SanitizeError(err))
		}
	}
	for _, it := range items {
		it.ScopeCanConfirm, it.ScopeConfirmers = may, names
	}
}
