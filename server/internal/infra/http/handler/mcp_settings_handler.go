package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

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
	UpdateMCPFindingDetails(ctx context.Context, tenantID string, on bool, actx auditapp.AuditContext) (*tenant.MCPSettings, error)
	UpdateAIActs(ctx context.Context, tenantID, mode string, acts map[string]string, limits map[string]int, actx auditapp.AuditContext) (*tenant.MCPSettings, error)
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
	// installation is the public address applications connect to.
	installation mcpoauth.Installation
	// privateCA returns the SHA-256 of the installation's own certificate
	// authorities; nil with a public certificate.
	privateCA func() []string
	reconnect MCPReconnectReader
}

// MCPReconnectReader names the caller's applications that were connected
// before they could be allowed to work on findings (*mcpoauth.Service).
type MCPReconnectReader interface {
	ToReconnect(ctx context.Context, tenantID, userID shared.ID) ([]string, error)
}

// SetReconnect lets the connect page tell a person which of their applications
// to connect again.
func (h *MCPSettingsHandler) SetReconnect(r MCPReconnectReader) { h.reconnect = r }

// SetInstallation gives the connect page the address applications must use and
// the certificate authorities their computers have to trust.
func (h *MCPSettingsHandler) SetInstallation(in mcpoauth.Installation, privateCA func() []string) {
	h.installation, h.privateCA = in, privateCA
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
	// FindingDetails: verified applications may read descriptions, places and
	// evidence of findings when their person agrees; since when, and the id
	// of who turned it on. Changed only with POST and DELETE
	// .../settings/finding-details.
	FindingDetails      bool       `json:"finding_details"`
	FindingDetailsSince *time.Time `json:"finding_details_since,omitempty"`
	FindingDetailsBy    string     `json:"finding_details_by,omitempty"`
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
	if d := s.FindingDetails; d != nil {
		at := d.At
		out.FindingDetails, out.FindingDetailsSince, out.FindingDetailsBy = true, &at, d.By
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

// Values of MCPStatusResponse.SignIn.
const (
	mcpSignInOn             = "on"
	mcpSignInNoHTTPSAddress = "no_https_address"
)

// MCPStatusResponse says which ways to connect work (on or off, nothing else
// of the policy) and what is public about the installation's address.
type MCPStatusResponse struct {
	Enabled bool `json:"enabled"`
	// APIKeysAllowed: a job may use an API key on the MCP server.
	APIKeysAllowed bool `json:"api_keys_allowed"`
	// DeviceFlowAllowed: a terminal may sign in with a typed code.
	DeviceFlowAllowed bool `json:"device_flow_allowed"`
	// RequireDPoP: only applications that prove their key on every request.
	RequireDPoP bool `json:"require_dpop"`
	// Address is the public address applications must use; empty when none is set.
	Address string `json:"address"`
	// AddressInternal: the internet plainly cannot reach the address.
	AddressInternal bool `json:"address_internal"`
	// SignIn: applications can sign in, or cannot because the address is not https.
	SignIn string `json:"sign_in" enums:"on,no_https_address"`
	// PrivateCA: SHA-256 (hex) of the installation's own certificate
	// authorities; null with a public certificate.
	PrivateCA []string `json:"private_ca" extensions:"x-nullable"`
	// ToReconnect are the caller's own applications that may do more for them
	// once they are connected again; absent when there is none.
	ToReconnect []string `json:"to_reconnect,omitempty"`
}

// Status serves GET /api/v1/mcp-access/status: on or off, for every member,
// so that nobody follows steps the policy refuses. No host of the policy and
// no scope; the address and the certificates are public. Only the
// applications to connect again are the caller's own.
// @Summary      Which ways to connect an AI application work in the organization
// @Description  On or off, readable by every member: connecting at all, API keys, signing in with a code, and whether an application must prove its key (DPoP). Also the public address applications must use, whether it is plainly internal, whether signing in works there, and the SHA-256 of the installation's own certificate authorities, and the caller's own applications to connect again. The policy itself is read by owners and administrators.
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
	out := MCPStatusResponse{
		Enabled: !s.Disabled, APIKeysAllowed: !s.APIKeysDisabled,
		DeviceFlowAllowed: !s.DeviceFlowDisabled, RequireDPoP: s.RequireDPoP,
		Address: h.installation.Address, AddressInternal: h.installation.Internal,
		SignIn: mcpSignInNoHTTPSAddress,
	}
	if h.installation.SignIn {
		out.SignIn = mcpSignInOn
	}
	if h.privateCA != nil {
		out.PrivateCA = h.privateCA()
	}
	out.ToReconnect = h.toReconnect(r.Context())
	writeJSON(w, http.StatusOK, out)
}

// toReconnect is a hint: without an answer the page shows its steps all the same.
func (h *MCPSettingsHandler) toReconnect(ctx context.Context) []string {
	tenantID, terr := shared.IDFromString(middleware.GetTenantID(ctx))
	userID, uerr := shared.IDFromString(middleware.GetUserID(ctx))
	if h.reconnect == nil || terr != nil || uerr != nil {
		return nil
	}
	names, err := h.reconnect.ToReconnect(ctx, tenantID, userID)
	if err != nil {
		h.logger.Warn("mcp status: applications to connect again", "error", logger.SanitizeError(err))
		return nil
	}
	return names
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
	saved, err := h.store.UpdateMCPSettings(ctx, middleware.GetTenantID(ctx), s, mcpSettingsActor(r))
	if err == nil && h.work != nil {
		tenantID, werr := shared.IDFromString(middleware.GetTenantID(ctx))
		if werr == nil {
			werr = h.work.EnforcePolicy(ctx, tenantID)
		}
		if werr != nil { // the sweep ends what is left
			h.logger.Warn("mcp settings: open work not ended yet", "error", logger.SanitizeError(werr))
		}
	}
	h.saved(w, saved, err)
}

func mcpSettingsActor(r *http.Request) auditapp.AuditContext {
	return auditapp.AuditContext{
		ActorID: middleware.GetUserID(r.Context()), ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	}
}

// AllowFindingDetails serves POST /api/v1/mcp-access/settings/finding-details.
// @Summary      Let AI applications read details of findings
// @Description  Lets verified AI applications read the description, place and evidence of findings through get_finding, on connections whose person agrees on the consent page after this moment. Login data is removed first; what cannot be cleaned is left out. Off by default, and separate from what the platform's own AI may read. Turning it off and on again asks every person again. Owners and administrators; needs a recent sign-in; audited critical, and owners and administrators are told.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  MCPSettingsResponse
// @Failure      409  {object}  apierror.Error
// @Router       /mcp-access/settings/finding-details [post]
func (h *MCPSettingsHandler) AllowFindingDetails(w http.ResponseWriter, r *http.Request) {
	h.setFindingDetails(w, r, true)
}

// StopFindingDetails serves DELETE /api/v1/mcp-access/settings/finding-details.
// @Summary      Stop AI applications from reading details of findings
// @Description  Counts from the next request of every connection. One click, no recent sign-in. Owners and administrators; audited.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  MCPSettingsResponse
// @Failure      409  {object}  apierror.Error
// @Router       /mcp-access/settings/finding-details [delete]
func (h *MCPSettingsHandler) StopFindingDetails(w http.ResponseWriter, r *http.Request) {
	h.setFindingDetails(w, r, false)
}

func (h *MCPSettingsHandler) setFindingDetails(w http.ResponseWriter, r *http.Request, on bool) {
	saved, err := h.store.UpdateMCPFindingDetails(r.Context(), middleware.GetTenantID(r.Context()), on, mcpSettingsActor(r))
	h.saved(w, saved, err)
}

// saved answers a write of the policy.
func (h *MCPSettingsHandler) saved(w http.ResponseWriter, saved *tenant.MCPSettings, err error) {
	//errmap:ok the store's conflict names no next step for the person
	if errors.Is(err, shared.ErrConflict) {
		apierror.Conflict("The settings changed meanwhile; reload and try again").WriteJSON(w)
		return
	}
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "Settings")
		return
	}
	writeJSON(w, http.StatusOK, h.response(*saved))
}
