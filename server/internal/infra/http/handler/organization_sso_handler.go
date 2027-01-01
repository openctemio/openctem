package handler

import (
	"errors"
	"net/http"
	"time"

	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// OrganizationSSOHandler serves an organization's own sign-in settings.
type OrganizationSSOHandler struct {
	svc *ownersso.Service
	log *logger.Logger
	// secureCookies: the setup cookie carries the Secure flag, as the sign-in
	// cookies do.
	secureCookies bool
}

// SetSecureCookies says whether cookies carry the Secure flag.
func (h *OrganizationSSOHandler) SetSecureCookies(secure bool) { h.secureCookies = secure }

// NewOrganizationSSOHandler builds the handler.
func NewOrganizationSSOHandler(svc *ownersso.Service, log *logger.Logger) *OrganizationSSOHandler {
	return &OrganizationSSOHandler{svc: svc, log: log.With("handler", "organization-sso")}
}

// OrganizationSSOResponse is the sign-in settings of the caller's
// organization. It never carries a secret.
type OrganizationSSOResponse struct {
	Setup           OrganizationSSOSetup           `json:"setup"`
	SSORequired     bool                           `json:"sso_required"`
	Connections     []OrganizationSSOConnection    `json:"connections"`
	Drafts          []OrganizationSSODraft         `json:"drafts"`
	ReturnAddresses OrganizationSSOReturnAddresses `json:"return_addresses"`
	TurnOn          *OrganizationSSOTurnOn         `json:"turn_on,omitempty"`
}

// OrganizationSSOSetup says whether the organization may set up sign-in.
type OrganizationSSOSetup struct {
	Allowed bool                 `json:"allowed"`
	Reason  *string              `json:"reason"`
	Locked  *OrganizationSSOLock `json:"locked"`
}

// OrganizationSSOLock is the platform administrator's lock.
type OrganizationSSOLock struct {
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

// OrganizationSSOConnection is a live connection.
type OrganizationSSOConnection struct {
	ID                    string   `json:"id"`
	Provider              string   `json:"provider"`
	Name                  string   `json:"name"`
	DirectoryID           string   `json:"directory_id"`
	ClientID              string   `json:"client_id"`
	Domains               []string `json:"domains"`
	On                    bool     `json:"on"`
	SetBy                 string   `json:"set_by"`
	CanSignIn             int      `json:"can_sign_in"`
	Members               int      `json:"members"`
	ClientSecretExpiresOn *string  `json:"client_secret_expires_on"`
}

// OrganizationSSODraft is a connection being prepared.
type OrganizationSSODraft struct {
	ID                    string                    `json:"id"`
	Provider              string                    `json:"provider"`
	ClientID              string                    `json:"client_id"`
	DirectoryID           string                    `json:"directory_id"`
	ClientSecretExpiresOn *string                   `json:"client_secret_expires_on"`
	Revision              int                       `json:"revision"`
	State                 string                    `json:"state"`
	PreparedBy            string                    `json:"prepared_by"`
	PreparedAt            time.Time                 `json:"prepared_at"`
	Test                  *OrganizationSSODraftTest `json:"test"`
	SentBackAt            *time.Time                `json:"sent_back_at"`
	ReplacesConnectionID  *string                   `json:"replaces_connection_id"`
}

// OrganizationSSODraftTest is the last test of a draft.
type OrganizationSSODraftTest struct {
	Status          string    `json:"status"`
	By              string    `json:"by"`
	Account         string    `json:"account"`
	WorkspaceDomain *string   `json:"workspace_domain"`
	At              time.Time `json:"at"`
	ExpiresAt       time.Time `json:"expires_at,omitzero"`
}

// OrganizationSSOReturnAddresses are the redirect URLs to register.
type OrganizationSSOReturnAddresses struct {
	EntraID         string `json:"entra_id"`
	GoogleWorkspace string `json:"google_workspace"`
}

// OrganizationSSOTurnOn is the proof an owner would be asked for.
type OrganizationSSOTurnOn struct {
	Way string `json:"way"`
	// First is the proof that comes before setting up an authenticator. With
	// way "code" it is "mail" for an account without a password (new phone).
	First string `json:"first,omitempty"`
	// SignInFirst: sign in at the provider again before a code is mailed.
	SignInFirst bool `json:"sign_in_first,omitempty"`
	// Reason, with way "platform": why no code can be mailed.
	Reason string `json:"reason,omitempty"`
	// AnotherOwnerCan: another owner has a code already. It names nobody.
	AnotherOwnerCan bool `json:"another_owner_can,omitempty"`
}

func toOrganizationSSOTurnOn(t ownersso.TurnOn) OrganizationSSOTurnOn {
	return OrganizationSSOTurnOn{
		Way: t.Way, First: t.First, SignInFirst: t.SignInFirst, Reason: t.Reason, AnotherOwnerCan: t.AnotherOwnerCan,
	}
}

// OrganizationSSORemovalResponse is what disconnecting would do.
type OrganizationSSORemovalResponse struct {
	Provider       string `json:"provider"`
	CanSignIn      int    `json:"can_sign_in"`
	Members        int    `json:"members"`
	MayLoseAccess  int    `json:"may_lose_access"`
	EndsOwnSession bool   `json:"ends_own_session"`
}

// OrganizationSSODisconnectRequest is the typed proof of a disconnect.
type OrganizationSSODisconnectRequest struct {
	TOTP     string `json:"totp,omitempty"`
	Password string `json:"password,omitempty"`
}

// OrganizationSSODisconnectResponse is what disconnecting did.
type OrganizationSSODisconnectResponse struct {
	SignedOut       int  `json:"signed_out"`
	OwnSessionEnded bool `json:"own_session_ended"`
}

// actor takes who asks from the session. An API key or an MCP token is not a
// person at a browser and is refused.
func (h *OrganizationSSOHandler) actor(w http.ResponseWriter, r *http.Request) (ownersso.Actor, bool) {
	ctx := r.Context()
	userID, err := shared.IDFromString(middleware.GetUserID(ctx))
	tenantID, tenantErr := shared.IDFromString(middleware.GetTenantID(ctx))
	sessionID := middleware.GetSessionID(ctx)
	if middleware.IsDelegatedCredential(ctx) || err != nil || tenantErr != nil || sessionID == "" {
		apierror.Forbidden("This needs a signed-in browser session").WriteJSON(w)
		return ownersso.Actor{}, false
	}
	return ownersso.Actor{TenantID: tenantID, UserID: userID, SessionID: sessionID, Owner: middleware.IsOwner(ctx)}, true
}

// Get handles GET /api/v1/organization/settings/sso.
// @Summary Read the organization's sign-in connections
// @Tags Tenants
// @Produce json
// @Success 200 {object} OrganizationSSOResponse
// @Failure 403 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/settings/sso [get]
func (h *OrganizationSSOHandler) Get(w http.ResponseWriter, r *http.Request) {
	a, ok := h.actor(w, r)
	if !ok {
		return
	}
	v, err := h.svc.Overview(r.Context(), a)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, toOrganizationSSOResponse(v))
}

// Removal handles GET /api/v1/organization/settings/sso/connections/{id}/removal.
// @Summary What disconnecting a sign-in connection would do
// @Tags Tenants
// @Produce json
// @Param id path string true "Connection ID"
// @Success 200 {object} OrganizationSSORemovalResponse
// @Failure 403 {object} apierror.Error
// @Failure 404 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/settings/sso/connections/{id}/removal [get]
func (h *OrganizationSSOHandler) Removal(w http.ResponseWriter, r *http.Request) {
	a, id, ok := h.connectionRequest(w, r)
	if !ok {
		return
	}
	v, err := h.svc.Removal(r.Context(), a, id)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, OrganizationSSORemovalResponse(*v))
}

// Disconnect handles POST /api/v1/organization/settings/sso/connections/{id}/disconnect.
// @Summary Disconnect a sign-in connection
// @Tags Tenants
// @Accept json
// @Produce json
// @Param id path string true "Connection ID"
// @Param request body OrganizationSSODisconnectRequest true "Authenticator code, or password for an account without one"
// @Success 200 {object} OrganizationSSODisconnectResponse
// @Failure 403 {object} apierror.Error
// @Failure 404 {object} apierror.Error
// @Failure 409 {object} apierror.Error
// @Failure 429 {object} apierror.Error
// @Security BearerAuth
// @Router /organization/settings/sso/connections/{id}/disconnect [post]
func (h *OrganizationSSOHandler) Disconnect(w http.ResponseWriter, r *http.Request) {
	a, id, ok := h.connectionRequest(w, r)
	if !ok {
		return
	}
	var req OrganizationSSODisconnectRequest
	if !decodeSSOBody(w, r, &req) {
		return
	}
	actx := selfAuditContext(r)
	actx.TenantID = a.TenantID.String()
	res, err := h.svc.Disconnect(r.Context(), a, id, authapp.StepUpProof{TOTP: req.TOTP, Password: req.Password}, actx)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, OrganizationSSODisconnectResponse(*res))
}

func (h *OrganizationSSOHandler) connectionRequest(w http.ResponseWriter, r *http.Request) (ownersso.Actor, shared.ID, bool) {
	a, ok := h.actor(w, r)
	if !ok {
		return a, shared.ID{}, false
	}
	id, err := shared.IDFromString(r.PathValue("id"))
	if err != nil {
		apierror.NotFound("Connection").WriteJSON(w)
		return a, shared.ID{}, false
	}
	return a, id, true
}

// writeError answers a refusal; what it does not name is logged and answered
// without detail.
func (h *OrganizationSSOHandler) writeError(w http.ResponseWriter, err error) {
	if writeDraftError(w, err) {
		return
	}
	switch {
	case errors.Is(err, identityprovider.ErrNotFound):
		apierror.NotFound("Connection").WriteJSON(w)
	case errors.Is(err, ownersso.ErrOwnerOnly), errors.Is(err, identityprovider.ErrActorNotOwner):
		apierror.Forbidden("Only an owner of the organization can do this").WriteJSON(w)
	case errors.Is(err, ownersso.ErrSetByPlatform):
		apierror.FromCode(apierror.CodeSetByPlatformAdministrator).WriteJSON(w)
	case errors.Is(err, identityprovider.ErrLastConnection):
		apierror.FromCode(apierror.CodeLastSSOConnection).WriteJSON(w)
	case errors.Is(err, identityprovider.ErrLastWayForOwners):
		apierror.FromCode(apierror.CodeLastWayForOwners).WriteJSON(w)
	case writeProofError(w, err):
	case writeSetupError(w, err):
	default:
		h.log.Error("organization sign-in", "error", logger.SanitizeError(err))
		apierror.InternalServerError("the sign-in settings are not available").WriteJSON(w)
	}
}

// writeSetupError answers the refusals of setting an authenticator up inside a
// turn-on, as the two-factor endpoints do.
func writeSetupError(w http.ResponseWriter, err error) bool {
	var needed *authapp.SetupCodeNeededError
	if errors.As(err, &needed) {
		apierror.New(http.StatusConflict, codeSetupCodeNeeded, "A setup code from a platform administrator is needed.").
			WithDetails(map[string]any{formReason: needed.Reason}).
			WriteJSON(w)
		return true
	}
	return writeAuthTableError(w, err)
}

func toOrganizationSSOResponse(v *ownersso.Overview) OrganizationSSOResponse {
	out := OrganizationSSOResponse{
		Setup:           OrganizationSSOSetup{Allowed: v.Setup.Allowed},
		SSORequired:     v.SSORequired,
		Connections:     make([]OrganizationSSOConnection, 0, len(v.Connections)),
		Drafts:          make([]OrganizationSSODraft, 0, len(v.Drafts)),
		ReturnAddresses: OrganizationSSOReturnAddresses(v.ReturnAddresses),
	}
	if v.Setup.Reason != "" {
		out.Setup.Reason = &v.Setup.Reason
	}
	if l := v.Setup.Lock; l != nil {
		out.Setup.Locked = &OrganizationSSOLock{At: l.At, Reason: l.Reason}
	}
	if v.TurnOn != nil {
		view := toOrganizationSSOTurnOn(*v.TurnOn)
		out.TurnOn = &view
	}
	for _, c := range v.Connections {
		out.Connections = append(out.Connections, toOrganizationSSOConnection(c))
	}
	for _, d := range v.Drafts {
		out.Drafts = append(out.Drafts, toOrganizationSSODraft(d))
	}
	return out
}

func toOrganizationSSOConnection(c ownersso.Connection) OrganizationSSOConnection {
	domains := c.Domains
	if domains == nil {
		domains = []string{}
	}
	return OrganizationSSOConnection{
		ID: c.ID, Provider: c.Provider, Name: c.Name, DirectoryID: c.DirectoryID, ClientID: c.ClientID,
		Domains: domains, On: c.On, SetBy: c.SetBy, CanSignIn: c.CanSignIn, Members: c.Members,
		ClientSecretExpiresOn: formatDate(c.ClientSecretExpiresOn),
	}
}

func toOrganizationSSODraft(d ownersso.Draft) OrganizationSSODraft {
	out := OrganizationSSODraft{
		ID: d.ID, Provider: d.Provider, ClientID: d.ClientID, DirectoryID: d.DirectoryID,
		ClientSecretExpiresOn: formatDate(d.ClientSecretExpiresOn), Revision: d.Revision, State: d.State,
		PreparedBy: d.PreparedBy, PreparedAt: d.PreparedAt, SentBackAt: d.SentBackAt,
		ReplacesConnectionID: d.ReplacesConnectionID,
	}
	if t := d.Test; t != nil {
		test := OrganizationSSODraftTest(*t)
		out.Test = &test
	}
	return out
}

func formatDate(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := t.Format(time.DateOnly)
	return &s
}
