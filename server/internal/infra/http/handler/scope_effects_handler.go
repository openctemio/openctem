package handler

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ScopeEffectReader says how far an organization's out-of-scope changes are
// applied (*scope.Effects).
type ScopeEffectReader interface {
	State(ctx context.Context, tenantID shared.ID) (scopedom.EffectState, error)
}

// SetEffectReader wires GET /scope/effects.
func (h *ScopeHandler) SetEffectReader(r ScopeEffectReader) { h.effects = r }

// ScopeEffectsResponse is whether the last scope change is still being
// applied to the lists and figures.
type ScopeEffectsResponse struct {
	// Applying: the lists may not show the last change yet.
	Applying bool `json:"applying"`
	// Failing: the last attempt failed. The lists keep what they showed and
	// the platform tries again by itself.
	Failing bool `json:"failing"`
}

// GetEffects handles GET /api/v1/scope/effects
// @Summary      Is a scope change still being applied
// @Description  Whether the organization's last out-of-scope change (an exclusion, an ownership decision, an archived asset) is still being applied to the lists and figures.
// @Tags         Scope
// @Produce      json
// @Success      200  {object}  ScopeEffectsResponse
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/effects [get]
func (h *ScopeHandler) GetEffects(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil || h.effects == nil {
		apierror.InternalServerError("the state of scope changes is not available").WriteJSON(w)
		return
	}
	st, err := h.effects.State(r.Context(), tenantID)
	if err != nil {
		h.logger.Error("scope effects: read", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to read the state of scope changes").WriteJSON(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ScopeEffectsResponse{Applying: st.Applying, Failing: st.Failing})
}
