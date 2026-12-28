package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// MCPSettingsStore reads and writes the organization's MCP policy
// (*tenant.TenantService).
type MCPSettingsStore interface {
	GetMCPSettings(ctx context.Context, tenantID string) (*tenant.MCPSettings, error)
	UpdateMCPSettings(ctx context.Context, tenantID string, ms tenant.MCPSettings, actx auditapp.AuditContext) (*tenant.MCPSettings, error)
	UpdateAIActs(ctx context.Context, tenantID, mode string, acts map[string]string, actx auditapp.AuditContext) (*tenant.MCPSettings, error)
}

// MCPSettingsHandler serves /api/v1/mcp-access/settings: the organization's
// policy for AI applications on the MCP server (RFC-062 §8).
type MCPSettingsHandler struct {
	store        MCPSettingsStore
	trustedHosts []string
	logger       *logger.Logger
	work         MCPWorkPolicy
	// actGroups are the kinds of work shown in "when AI has to ask".
	actGroups func() []aiact.Group
}

// MCPWorkPolicy ends the open work of applications the policy gives none any
// more (*aiagentwork.Service).
type MCPWorkPolicy interface {
	EnforcePolicy(ctx context.Context, tenant shared.ID) error
}

// SetWork makes a change of the policy end work at once.
func (h *MCPSettingsHandler) SetWork(p MCPWorkPolicy) { h.work = p }

// NewMCPSettingsHandler builds the handler. trustedHosts is the platform
// list shown read-only next to the organization's own.
func NewMCPSettingsHandler(store MCPSettingsStore, trustedHosts []string, log *logger.Logger) *MCPSettingsHandler {
	return &MCPSettingsHandler{store: store, trustedHosts: mcpoauthapp.NormalizeTrustedHosts(trustedHosts), logger: log.With("handler", "mcp-settings")}
}

// MCPScopeInfo describes one scope for the settings page.
type MCPScopeInfo struct {
	Scope string `json:"scope"`
	Title string `json:"title"`
	Write bool   `json:"write"`
}

// MCPSettingsResponse is the organization's MCP policy.
type MCPSettingsResponse struct {
	Enabled bool `json:"enabled"`
	// AnyClient: members may connect applications nobody vouches for.
	AnyClient   bool     `json:"any_client"`
	ClientHosts []string `json:"client_hosts"`
	// Scopes members may grant; empty means every scope.
	Scopes         []string `json:"scopes"`
	APIKeysAllowed bool     `json:"api_keys_allowed"`
	// RefreshDays: 0 means 90.
	RefreshDays int `json:"refresh_days"`
	// RequireDPoP: only DPoP-bound tokens (RFC 9449).
	RequireDPoP bool `json:"require_dpop"`
	// DeviceFlowAllowed: members may sign a terminal in with a user code
	// (the device authorization grant).
	DeviceFlowAllowed bool `json:"device_flow_allowed"`
	// MaxTLP: the most restrictive TLP of a pentest campaign AI
	// applications may read (clear, green, amber, amber_strict, red).
	MaxTLP string `json:"max_tlp"`
	// NoWorkClients are the applications (client_ref) nobody may give work to;
	// NoWorkUnverified: neither to any application nobody vouches for.
	NoWorkClients        []string       `json:"no_work_clients"`
	NoWorkUnverified     bool           `json:"no_work_unverified"`
	EffectiveRefreshDays int            `json:"effective_refresh_days"`
	PlatformClientHosts  []string       `json:"platform_client_hosts"`
	AvailableScopes      []MCPScopeInfo `json:"available_scopes"`
}

// MCPSettingsUpdateRequest replaces the policy.
type MCPSettingsUpdateRequest struct {
	Enabled        bool     `json:"enabled"`
	AnyClient      bool     `json:"any_client"`
	ClientHosts    []string `json:"client_hosts"`
	Scopes         []string `json:"scopes"`
	APIKeysAllowed bool     `json:"api_keys_allowed"`
	RefreshDays    int      `json:"refresh_days"`
	RequireDPoP    bool     `json:"require_dpop"`
	// DeviceFlowAllowed: absent keeps the current value.
	DeviceFlowAllowed *bool `json:"device_flow_allowed,omitempty"`
	// MaxTLP: "" keeps the default (amber).
	MaxTLP string `json:"max_tlp" validate:"omitempty,oneof=clear green amber amber_strict red"`
	// NoWorkClients and NoWorkUnverified: absent keeps the current value.
	NoWorkClients    []string `json:"no_work_clients,omitempty"`
	NoWorkUnverified *bool    `json:"no_work_unverified,omitempty"`
}

func (h *MCPSettingsHandler) response(s tenant.MCPSettings) MCPSettingsResponse {
	out := MCPSettingsResponse{
		Enabled: !s.Disabled, AnyClient: s.AnyClient, ClientHosts: s.ClientHosts, Scopes: s.Scopes,
		APIKeysAllowed: !s.APIKeysDisabled, RefreshDays: s.RefreshDays, EffectiveRefreshDays: s.RefreshLimitDays(),
		RequireDPoP:         s.RequireDPoP,
		DeviceFlowAllowed:   !s.DeviceFlowDisabled,
		MaxTLP:              s.AIMaxTLP(),
		PlatformClientHosts: h.trustedHosts,
		NoWorkClients:       s.NoWorkClients, NoWorkUnverified: s.NoWorkUnverified,
	}
	if out.NoWorkClients == nil {
		out.NoWorkClients = []string{}
	}
	if out.ClientHosts == nil {
		out.ClientHosts = []string{}
	}
	if out.Scopes == nil {
		out.Scopes = []string{}
	}
	if out.PlatformClientHosts == nil {
		out.PlatformClientHosts = []string{}
	}
	for _, sc := range mcpoauth.AllScopes() {
		out.AvailableScopes = append(out.AvailableScopes, MCPScopeInfo{Scope: string(sc), Title: mcpoauth.Title(sc), Write: mcpoauth.IsWrite(sc)})
	}
	return out
}

// Get serves GET /api/v1/mcp-access/settings.
// @Summary      Read the organization policy for AI applications
// @Description  Whether the MCP server is on for the organization, which applications may connect (verified only, or any), the organization's trusted client hosts and the platform's, the scopes members may grant, whether oct_ keys work on MCP, how long a connection lasts, whether terminals may sign in with a user code, and the highest TLP of a pentest campaign AI applications may read.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  MCPSettingsResponse
// @Router       /mcp-access/settings [get]
func (h *MCPSettingsHandler) Get(w http.ResponseWriter, r *http.Request) {
	s, err := h.store.GetMCPSettings(r.Context(), middleware.GetTenantID(r.Context()))
	if err != nil {
		h.logger.Error("mcp settings: read", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to read the settings").WriteJSON(w)
		return
	}
	writeJSON(w, http.StatusOK, h.response(*s))
}

// MCPStatusResponse says which ways to connect work: on or off, nothing else
// of the policy.
type MCPStatusResponse struct {
	Enabled bool `json:"enabled"`
	// APIKeysAllowed: a job may use an API key on the MCP server.
	APIKeysAllowed bool `json:"api_keys_allowed"`
	// DeviceFlowAllowed: a terminal may sign in with a typed code.
	DeviceFlowAllowed bool `json:"device_flow_allowed"`
	// RequireDPoP: only applications that prove their key on every request.
	RequireDPoP bool `json:"require_dpop"`
}

// Status serves GET /api/v1/mcp-access/status: on or off, for every member,
// so that nobody follows steps the policy refuses. No host and no scope.
// @Summary      Which ways to connect an AI application work in the organization
// @Description  On or off, readable by every member: connecting at all, API keys, signing in with a code, and whether an application must prove its key (DPoP). The policy itself is read by owners and administrators.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  MCPStatusResponse
// @Router       /mcp-access/status [get]
func (h *MCPSettingsHandler) Status(w http.ResponseWriter, r *http.Request) {
	s, err := h.store.GetMCPSettings(r.Context(), middleware.GetTenantID(r.Context()))
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "Settings")
		return
	}
	writeJSON(w, http.StatusOK, MCPStatusResponse{
		Enabled: !s.Disabled, APIKeysAllowed: !s.APIKeysDisabled,
		DeviceFlowAllowed: !s.DeviceFlowDisabled, RequireDPoP: s.RequireDPoP,
	})
}

// Update serves PUT /api/v1/mcp-access/settings.
// @Summary      Change the organization policy for AI applications
// @Description  Replaces the policy. It applies to the next request of every existing connection. Needs a recent sign-in. Audited.
// @Tags         MCP
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body MCPSettingsUpdateRequest true "Policy"
// @Success      200  {object}  MCPSettingsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /mcp-access/settings [put]
func (h *MCPSettingsHandler) Update(w http.ResponseWriter, r *http.Request) {
	limitBody(w, r)
	var req MCPSettingsUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	s := tenant.MCPSettings{
		Disabled: !req.Enabled, AnyClient: req.AnyClient, ClientHosts: req.ClientHosts, Scopes: req.Scopes,
		APIKeysDisabled: !req.APIKeysAllowed, RefreshDays: req.RefreshDays, RequireDPoP: req.RequireDPoP,
		MaxTLP: req.MaxTLP,
	}
	ctx := r.Context()
	if req.DeviceFlowAllowed == nil || req.NoWorkClients == nil || req.NoWorkUnverified == nil {
		// A caller that does not know a field keeps what is stored.
		cur, err := h.store.GetMCPSettings(ctx, middleware.GetTenantID(ctx))
		if err != nil {
			h.logger.Error("mcp settings: read", "error", logger.SanitizeError(err))
			apierror.InternalServerError("failed to read the settings").WriteJSON(w)
			return
		}
		s.DeviceFlowDisabled, s.NoWorkClients, s.NoWorkUnverified = cur.DeviceFlowDisabled, cur.NoWorkClients, cur.NoWorkUnverified
	}
	if req.DeviceFlowAllowed != nil {
		s.DeviceFlowDisabled = !*req.DeviceFlowAllowed
	}
	if req.NoWorkClients != nil {
		s.NoWorkClients = req.NoWorkClients
	}
	if req.NoWorkUnverified != nil {
		s.NoWorkUnverified = *req.NoWorkUnverified
	}
	if err := mcpoauthapp.ValidatePolicy(&s); err != nil {
		apierror.BadRequest(easmValidationMessage(err)).WriteJSON(w)
		return
	}
	saved, err := h.store.UpdateMCPSettings(ctx, middleware.GetTenantID(ctx), s, auditapp.AuditContext{
		ActorID: middleware.GetUserID(ctx), ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	})
	if err != nil {
		switch {
		case errors.Is(err, shared.ErrValidation):
			apierror.BadRequest(easmValidationMessage(err)).WriteJSON(w)
		case errors.Is(err, shared.ErrConflict):
			apierror.Conflict("The settings changed meanwhile; reload and try again").WriteJSON(w)
		default:
			h.logger.Error("mcp settings: write", "error", logger.SanitizeError(err))
			apierror.InternalServerError("failed to save the settings").WriteJSON(w)
		}
		return
	}
	if h.work != nil {
		tenantID, err := shared.IDFromString(middleware.GetTenantID(ctx))
		if err == nil {
			err = h.work.EnforcePolicy(ctx, tenantID)
		}
		if err != nil { // the sweep ends what is left
			h.logger.Warn("mcp settings: open work not ended yet", "error", logger.SanitizeError(err))
		}
	}
	writeJSON(w, http.StatusOK, h.response(*saved))
}
