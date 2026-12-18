package handler

import (
	"encoding/json"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/bundledconnector"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SetBundledConnector wires "This platform" for Tenable.sc integrations: the
// installation's own connector (docs/architecture/tenable-sc-connector.md).
func (h *IntegrationHandler) SetBundledConnector(b *bundledconnector.Service) { h.bundled = b }

// TenableSCPlacementResponse says where a Tenable.sc connector may run for
// the caller's organization.
type TenableSCPlacementResponse struct {
	// Platform is "This platform": available, or the reason it is not
	// (not_installed, not_enrolled, offline, several_organizations).
	Platform TenableSCPlatformPlacement `json:"platform"`
}

// TenableSCPlatformPlacement is the availability of "This platform".
type TenableSCPlatformPlacement struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

// TenableSCPlacement answers GET /api/v1/integrations/tenable-sc/placement:
// whether the organization may place a Tenable.sc integration on this
// platform. It names no sensor: the designated connector's id stays
// server-side.
// @Summary      Where a Tenable.sc connector may run
// @Description  Whether the organization may place a Tenable.sc integration on this platform, or the reason it may not
// @Tags         Integrations
// @Produce      json
// @Success      200  {object}  TenableSCPlacementResponse
// @Failure      401  {object}  map[string]string  "Unauthorized"
// @Failure      403  {object}  map[string]string  "Forbidden"
// @Failure      500  {object}  map[string]string  "Internal server error"
// @Security     BearerAuth
// @Router       /integrations/tenable-sc/placement [get]
func (h *IntegrationHandler) TenableSCPlacement(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	out := TenableSCPlacementResponse{Platform: TenableSCPlatformPlacement{Reason: bundledconnector.ReasonNotInstalled}}
	if h.bundled != nil {
		tid, err := shared.IDFromString(tenantID)
		if err != nil {
			h.handleServiceError(w, err)
			return
		}
		a, err := h.bundled.Availability(r.Context(), tid)
		if err != nil {
			h.handleServiceError(w, err)
			return
		}
		out.Platform = TenableSCPlatformPlacement{Available: a.Available, Reason: a.Reason}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(out)
}
