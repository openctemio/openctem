package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// MCPOAuthHandler serves the authorization server of the MCP endpoint
// (RFC-062): its metadata, /oauth/authorize, /oauth/token, /oauth/revoke and
// the consent API the web consent page calls.
type MCPOAuthHandler struct {
	svc *mcpoauthapp.Service
	log *logger.Logger
}

// NewMCPOAuthHandler builds the handler.
func NewMCPOAuthHandler(svc *mcpoauthapp.Service, log *logger.Logger) *MCPOAuthHandler {
	return &MCPOAuthHandler{svc: svc, log: log.With("handler", "mcp-oauth")}
}

// SetStepUpGate sets the re-authentication check that approving access to
// all organization data needs.
func (h *MCPOAuthHandler) SetStepUpGate(g shared.RecentAuthGate) { h.svc.SetStepUpGate(g) }

// Paths of the authorization server, relative to the issuer.
const (
	mcpAuthorizePath = "/oauth/authorize"
	mcpTokenPath     = "/oauth/token"
	mcpRevokePath    = "/oauth/revoke"
	mcpRegisterPath  = "/oauth/register"
	// mcpDeviceAuthorizationPath is the RFC 8628 device authorization
	// endpoint (the terminal asks for a device code and a user code).
	mcpDeviceAuthorizationPath = "/oauth/device_authorization"
	// mcpConsentPage is the web page that asks the person.
	mcpConsentPage = "/oauth/consent"
	// maxOAuthFormBytes bounds a token or revocation request body.
	maxOAuthFormBytes = 16 * 1024
)

// authorizationServerMetadata is the RFC 8414 document.
type authorizationServerMetadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	RevocationEndpoint                         string   `json:"revocation_endpoint"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	ResponseModesSupported                     []string `json:"response_modes_supported"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	RevocationEndpointAuthMethodsSupported     []string `json:"revocation_endpoint_auth_methods_supported"`
	ScopesSupported                            []string `json:"scopes_supported"`
	ClientIDMetadataDocumentSupported          bool     `json:"client_id_metadata_document_supported"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
	RegistrationEndpoint                       string   `json:"registration_endpoint,omitempty"`
	DPoPSigningAlgValuesSupported              []string `json:"dpop_signing_alg_values_supported"`
	DeviceAuthorizationEndpoint                string   `json:"device_authorization_endpoint"`
}

// ServerMetadata serves GET /.well-known/oauth-authorization-server.
func (h *MCPOAuthHandler) ServerMetadata(w http.ResponseWriter, _ *http.Request) {
	e := h.svc.Endpoints()
	scopes := mcpoauth.OfferedScopes()
	names := make([]string, len(scopes))
	for i, s := range scopes {
		names[i] = string(s)
	}
	registration := ""
	if h.svc.DynamicRegistrationEnabled() {
		registration = e.Issuer + mcpRegisterPath
	}
	writePublicMetadata(w, authorizationServerMetadata{
		RegistrationEndpoint:                       registration,
		DPoPSigningAlgValuesSupported:              mcpoauthapp.DPoPAlgorithms(),
		Issuer:                                     e.Issuer,
		AuthorizationEndpoint:                      e.Issuer + mcpAuthorizePath,
		TokenEndpoint:                              e.Issuer + mcpTokenPath,
		RevocationEndpoint:                         e.Issuer + mcpRevokePath,
		ResponseTypesSupported:                     []string{"code"},
		ResponseModesSupported:                     []string{"query"},
		GrantTypesSupported:                        []string{"authorization_code", "refresh_token", mcpoauth.DeviceGrantType},
		DeviceAuthorizationEndpoint:                e.Issuer + mcpDeviceAuthorizationPath,
		CodeChallengeMethodsSupported:              []string{"S256"},
		TokenEndpointAuthMethodsSupported:          []string{"none"},
		RevocationEndpointAuthMethodsSupported:     []string{"none"},
		ScopesSupported:                            names,
		ClientIDMetadataDocumentSupported:          true,
		AuthorizationResponseIssParameterSupported: true,
	})
}

// Authorize serves GET /oauth/authorize. A valid request is stored and the
// browser goes to the consent page; a request whose client or redirect URI
// cannot be trusted gets an error page and is never redirected (RFC 6749
// §4.1.2.1); any other error goes back to the client.
func (h *MCPOAuthHandler) Authorize(w http.ResponseWriter, r *http.Request) {
	id, aerr := h.svc.StartAuthorization(r.Context(), r.URL.Query())
	if aerr != nil {
		if aerr.Redirect {
			http.Redirect(w, r, h.svc.AuthorizeErrorRedirect(aerr), http.StatusFound)
			return
		}
		writeOAuthErrorPage(w, aerr)
		return
	}
	endpoints := h.svc.Endpoints()
	target := endpoints.Issuer + mcpConsentPage + "?" + url.Values{"request": {id.String()}}.Encode()
	// At an organization's own address the console opens the request in that
	// organization.
	if org, ok := endpoints.ParseResource(r.URL.Query().Get("resource")); ok && org != nil {
		target = weblink.WithOrg(target, org.String())
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

// oauthErrorPageTemplate is the page shown when an authorization request cannot be
// sent back to the client. Fixed text only: nothing from the request is
// echoed.
const oauthErrorPageTemplate = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Cannot connect the application</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;color:#222}@media(prefers-color-scheme:dark){body{background:#111;color:#ddd}}</style></head>
<body><h1>Cannot connect the application</h1><p>The application asked to connect to %s in a way that cannot be accepted (unknown application, or a return address it did not register). Nothing was shared.</p><p>%s</p></body></html>`

const (
	oauthErrorAdvice = `Contact whoever provides the application.`
	// The same words for every reason: this page needs no sign-in, so it must
	// not tell a stranger what the server's network answers.
	oauthErrorAdviceUnread = `The server could not read the application's description. It reads descriptions from public addresses only. An application inside your network must be registered by an owner or administrator of your organization, under Settings, Outside AI apps (MCP), Applications.`
)

func writeOAuthErrorPage(w http.ResponseWriter, e *mcpoauthapp.AuthorizeError) {
	hdr := w.Header()
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	hdr.Set("X-Frame-Options", "DENY")
	hdr.Set("X-OAuth-Error", e.Code)
	w.WriteHeader(http.StatusBadRequest)
	advice := oauthErrorAdvice
	if e.DocumentUnread {
		advice = oauthErrorAdviceUnread
	}
	_, _ = fmt.Fprintf(w, oauthErrorPageTemplate, html.EscapeString(brand.Name()), advice)
}

// Token serves POST /oauth/token.
func (h *MCPOAuthHandler) Token(w http.ResponseWriter, r *http.Request) {
	form, oerr := readOAuthForm(w, r)
	if oerr != nil {
		writeOAuthError(w, http.StatusBadRequest, oerr)
		return
	}
	proofs := r.Header.Values("DPoP")
	if len(proofs) > 1 {
		writeOAuthError(w, http.StatusBadRequest, &mcpoauthapp.OAuthError{Code: "invalid_dpop_proof", Description: "one DPoP proof per request"})
		return
	}
	proof := ""
	if len(proofs) == 1 {
		proof = proofs[0]
	}
	resp, oerr := h.svc.Token(r.Context(), form, proof, oauthActor(r))
	if oerr != nil {
		status := http.StatusBadRequest
		if oerr.Code == "invalid_client" {
			status = http.StatusUnauthorized
		}
		if oerr.Code == "server_error" {
			status = http.StatusInternalServerError
		}
		writeOAuthError(w, status, oerr)
		return
	}
	noStoreJSON(w, http.StatusOK, resp)
}

// DeviceAuthorization serves POST /oauth/device_authorization (RFC 8628
// §3.1): a terminal without a browser asks for a device code to poll with
// and a user code for the person to enter at verification_uri.
func (h *MCPOAuthHandler) DeviceAuthorization(w http.ResponseWriter, r *http.Request) {
	form, oerr := readOAuthForm(w, r)
	if oerr != nil {
		writeOAuthError(w, http.StatusBadRequest, oerr)
		return
	}
	resp, oerr := h.svc.StartDeviceAuthorization(r.Context(), form, oauthActor(r))
	if oerr != nil {
		status := http.StatusBadRequest
		switch oerr.Code {
		case "invalid_client":
			status = http.StatusUnauthorized
		case "server_error":
			status = http.StatusInternalServerError
		}
		writeOAuthError(w, status, oerr)
		return
	}
	noStoreJSON(w, http.StatusOK, resp)
}

// Revoke serves POST /oauth/revoke (RFC 7009). It answers 200 whether or not
// the token was known.
func (h *MCPOAuthHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	form, oerr := readOAuthForm(w, r)
	if oerr != nil {
		writeOAuthError(w, http.StatusBadRequest, oerr)
		return
	}
	h.svc.Revoke(r.Context(), form.Get("token"), form.Get("client_id"), oauthActor(r))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(http.StatusOK)
}

// readOAuthForm reads an application/x-www-form-urlencoded body. Client
// secrets are not supported: an Authorization header is invalid_client.
func readOAuthForm(w http.ResponseWriter, r *http.Request) (url.Values, *mcpoauthapp.OAuthError) {
	if r.Header.Get("Authorization") != "" {
		return nil, &mcpoauthapp.OAuthError{Code: "invalid_client", Description: "public clients only: send client_id, no client authentication"}
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return nil, &mcpoauthapp.OAuthError{Code: "invalid_request", Description: "content type must be application/x-www-form-urlencoded"}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		return nil, &mcpoauthapp.OAuthError{Code: "invalid_request", Description: "malformed form body"}
	}
	// Parameters only from the body, never the query string (tokens and
	// codes must not travel in URLs).
	if r.URL.RawQuery != "" {
		return nil, &mcpoauthapp.OAuthError{Code: "invalid_request", Description: "parameters must be sent in the body"}
	}
	return r.PostForm, nil
}

func writeOAuthError(w http.ResponseWriter, status int, e *mcpoauthapp.OAuthError) {
	noStoreJSON(w, status, map[string]string{"error": e.Code, "error_description": e.Description})
}

func noStoreJSON(w http.ResponseWriter, status int, v any) {
	hdr := w.Header()
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Pragma", "no-cache")
	// Public clients may run in a browser; nothing here relies on cookies.
	hdr.Set("Access-Control-Allow-Origin", "*")
	hdr.Del("Access-Control-Allow-Credentials")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthActor(r *http.Request) mcpoauthapp.Actor {
	return mcpoauthapp.Actor{IP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
		SessionID: middleware.GetSessionID(r.Context())}
}

// --- Consent API (signed-in session) ---------------------------------------

type consentScopeResponse struct {
	Scope   string `json:"scope"`
	Title   string `json:"title"`
	Write   bool   `json:"write"`
	Granted bool   `json:"granted"`
	// NotAllowed: the organization policy does not let members grant it.
	NotAllowed bool `json:"not_allowed"`
}

type consentRequestResponse struct {
	ID           string `json:"id"`
	ClientName   string `json:"client_name"`
	ClientID     string `json:"client_id"`
	ClientKind   string `json:"client_kind"`
	ClientHost   string `json:"client_host,omitempty"`
	RedirectHost string `json:"redirect_host"`
	RedirectURI  string `json:"redirect_uri"`
	LoopbackOnly bool   `json:"loopback_only"`
	// Document is where the description of the application came from. With
	// stored or shipped its publisher could not be read. Absent for a
	// registered application.
	Document string `json:"document,omitempty" enums:"published,stored,shipped"`
	// DocumentDate is the day the description was read or compared.
	DocumentDate string `json:"document_date,omitempty" example:"2026-12-29"`
	Verified     bool   `json:"verified"`
	// OrganizationFixed: the address the client was given names the session's
	// organization, so no other can be chosen.
	OrganizationFixed bool `json:"organization_fixed,omitempty"`
	// Blocked is why the organization policy refuses the application
	// (mcp_disabled, client_not_allowed), or empty.
	Blocked string `json:"blocked,omitempty"`
	// Requestable: blocked only because the publisher is not approved;
	// the member may ask an administrator (POST .../access-request).
	Requestable bool `json:"requestable"`
	// CanAllow: the caller may approve the publisher here (POST
	// .../allow-publisher).
	CanAllow bool `json:"can_allow"`
	// AccessRequested: a request for this publisher is already waiting.
	AccessRequested bool                   `json:"access_requested"`
	Scopes          []consentScopeResponse `json:"scopes"`
	// FullDataAvailable is always false: there is no separate choice, a
	// connection reads what its person may read.
	FullDataAvailable bool `json:"full_data_available"`
	// Reach is how the connection will read: "follows_person", what the
	// person may read, checked at every call.
	Reach string `json:"reach"`
	// ReadsAllData: the person's role reads all organization data now.
	ReadsAllData bool `json:"reads_all_data"`
	// FindingDetailsAvailable: the organization lets this application read
	// descriptions, places and evidence of findings when the person allows
	// it here.
	FindingDetailsAvailable bool `json:"finding_details_available"`
	// FindingDetailsUnavailable says why this application cannot get them
	// though the organization has them on ("unverified_application").
	FindingDetailsUnavailable string `json:"finding_details_unavailable,omitempty"`
	// WideReadAvailable: the application asks for "Read for you" (mcp:read)
	// beside narrower reading, so the person may take it away. WideRead is
	// how the choice starts: the person's last answer for this application,
	// true without one.
	WideReadAvailable bool `json:"wide_read_available"`
	WideRead          bool `json:"wide_read"`
	// AccessLevels are the choices of how much the application may do, the
	// widest first; missing when there is nothing to choose. AccessLevel is
	// where the choice starts: the widest, or reading only for an application
	// nobody vouches for.
	AccessLevels []consentLevelResponse `json:"access_levels,omitempty"`
	AccessLevel  string                 `json:"access_level,omitempty"`
	// Changes is what the organization does with a change: at_once, ask
	// (before every change) or read_only.
	Changes string `json:"changes" enums:"at_once,ask,read_only"`
	// AsksAlready: the person's last connection of the application asks before
	// each change; the page starts with that box ticked.
	AsksAlready bool `json:"asks_already"`
	// Work is the kinds of work the person may let the application take; null
	// when the organization or the person's role allows none.
	Work      *consentWorkResponse `json:"work"`
	ExpiresAt time.Time            `json:"expires_at"`
	// Flow is "code" (the application sent the browser here) or "device"
	// (a terminal showed a code the person typed in).
	Flow string `json:"flow"`
	// Device flow only: where and when the terminal asked, the address this
	// browser is on, and whether the two are the same.
	RequesterIP        string     `json:"requester_ip,omitempty"`
	RequesterUserAgent string     `json:"requester_user_agent,omitempty"`
	RequestedAt        *time.Time `json:"requested_at,omitempty"`
	YourIP             string     `json:"your_ip,omitempty"`
	SameAddress        bool       `json:"same_address"`
}

func (c *consentRequestResponse) setDocument(view *mcpoauthapp.ConsentView) {
	c.Document = string(view.Document)
	if !view.DocumentDate.IsZero() {
		c.DocumentDate = view.DocumentDate.UTC().Format(time.DateOnly)
	}
}

// consentWorkResponse is the part of the consent page about work.
type consentWorkResponse struct {
	// Agreed: the person agreed to some of it before. Without kinds in the
	// approval that stays, except with the access level read, which takes none.
	Agreed bool                  `json:"agreed"`
	Kinds  []consentKindResponse `json:"kinds"`
}

// consentKindResponse is one kind of work to tick.
type consentKindResponse struct {
	Kind string `json:"kind" enums:"check,fix_steps"`
	// Ticked: what the application says it can do is ticked in advance until
	// the person decided for the first time; after that, what they agreed to.
	Ticked        bool `json:"ticked"`
	Declared      bool `json:"declared"`
	TouchesTarget bool `json:"touches_target"`
}

func toConsentWork(c *aiagentwork.Connection) *consentWorkResponse {
	if c == nil {
		return nil
	}
	out := &consentWorkResponse{Agreed: len(c.Agreed) > 0}
	for _, k := range aiagentwork.Kinds() {
		out.Kinds = append(out.Kinds, consentKindResponse{Kind: string(k), Ticked: c.Ticked(k), Declared: c.Declares(k), TouchesTarget: c.Skill(k).TouchesTarget})
	}
	return out
}

// consentLevelResponse is one choice of access.
type consentLevelResponse struct {
	// Level is all, findings, propose or read.
	Level string `json:"level"`
	// Scopes are what the connection gets with it.
	Scopes []string `json:"scopes"`
}

// approveConsentRequest is the body of POST .../approve (optional).
type approveConsentRequest struct {
	// FullData is ignored: a connection reads what its person may read.
	FullData bool `json:"full_data"`
	// FindingDetails lets the connection read descriptions, places and
	// evidence of findings. 403 when finding_details_available is false.
	// Default false.
	FindingDetails bool `json:"finding_details"`
	// WideRead answers "Read for you" when wide_read_available is true. Not
	// true, or missing: mcp:read is not granted. It never adds a scope the
	// application did not ask for.
	WideRead *bool `json:"wide_read"`
	// AccessLevel is the chosen one of access_levels. Missing: every scope the
	// page listed as granted. One that was not offered is refused.
	AccessLevel string `json:"access_level"`
	// AskBeforeChanges: true makes the application ask the person before
	// each change, false lets it make changes at once. Missing: as the
	// person's last connection of this application, at once without one.
	AskBeforeChanges *bool `json:"ask_before_changes,omitempty"`
	// Kinds of work (check, fix_steps) the person ticked. Absent: what they
	// agreed to before stays.
	Kinds []string `json:"kinds"`
}

type consentDecisionResponse struct {
	// RedirectTo is where the browser goes; empty for a terminal sign-in
	// (the terminal picks the result up itself).
	RedirectTo string `json:"redirect_to"`
}

// enterDeviceCodeRequest is the body of POST /api/v1/oauth/device.
type enterDeviceCodeRequest struct {
	UserCode string `json:"user_code"`
}

// enterDeviceCodeResponse names the authorization request the consent page
// then shows.
type enterDeviceCodeResponse struct {
	RequestID string `json:"request_id"`
	// Org is the organization of the own address the terminal was given;
	// absent at the shared address. The consent page opens in it.
	Org string `json:"org,omitempty"`
}

// consentCaller reads the signed-in user, their organization and the
// request id. Only a browser session may answer a consent request.
func consentCaller(r *http.Request) (requestID, userID, tenantID shared.ID, ok bool) {
	ctx := r.Context()
	if middleware.IsAPIKeyAuthenticated(ctx) {
		return requestID, userID, tenantID, false
	}
	var err1, err2, err3 error
	requestID, err1 = shared.IDFromString(chi.URLParam(r, "id"))
	userID, err2 = shared.IDFromString(middleware.GetUserID(ctx))
	tenantID, err3 = shared.IDFromString(middleware.GetTenantID(ctx))
	return requestID, userID, tenantID, err1 == nil && err2 == nil && err3 == nil
}

// GetConsentRequest serves GET /api/v1/oauth/requests/{id}: what the consent
// page shows. Opening it claims the request for the signed-in user.
// @Summary      Read an AI application's connection request
// @Description  What the consent page shows for an MCP client asking to connect: the application, where it is published, where the browser returns, and the access in plain words, evaluated in the session's organization. The first signed-in user who opens a request claims it; for anyone else it is not found. Browser sessions only.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Authorization request id"
// @Success      200  {object}  consentRequestResponse
// @Failure      404  {object}  apierror.Error
// @Router       /oauth/requests/{id} [get]
func (h *MCPOAuthHandler) GetConsentRequest(w http.ResponseWriter, r *http.Request) {
	requestID, userID, tenantID, ok := consentCaller(r)
	if !ok {
		apierror.NotFound("Authorization request").WriteJSON(w)
		return
	}
	view, err := h.svc.ConsentRequest(r.Context(), requestID, userID, tenantID)
	if err != nil {
		h.consentError(w, err)
		return
	}
	out := consentRequestResponse{
		ID: view.RequestID, ClientName: view.ClientName, ClientID: view.ClientID, ClientKind: string(view.ClientKind),
		ClientHost: view.ClientHost, RedirectHost: view.RedirectHost, RedirectURI: view.RedirectURI,
		LoopbackOnly: view.LoopbackOnly, ExpiresAt: view.ExpiresAt, OrganizationFixed: view.OrganizationFixed, Verified: view.Verified, Blocked: view.Blocked,
		Requestable: view.Requestable, CanAllow: view.CanAllow, AccessRequested: view.AccessRequested,
		FullDataAvailable: view.FullDataAvailable, Reach: view.Reach, ReadsAllData: view.ReadsAllData, FindingDetailsAvailable: view.FindingDetailsAvailable,
		FindingDetailsUnavailable: string(view.FindingDetailsUnavailable),
		WideReadAvailable:         view.WideReadAvailable, WideRead: view.WideRead, Work: toConsentWork(view.Work), Flow: string(view.Flow),
	}
	if out.Flow == "" {
		out.Flow = string(mcpoauth.FlowCode)
	}
	out.setDocument(view)
	if view.Flow == mcpoauth.FlowDevice {
		at := view.RequestedAt
		out.RequesterIP, out.RequesterUserAgent, out.RequestedAt = view.RequesterIP, view.RequesterUserAgent, &at
		out.YourIP = getClientIP(r)
		out.SameAddress = out.YourIP != "" && out.YourIP == view.RequesterIP
	}
	out.AccessLevel = string(view.AccessLevel)
	out.Changes, out.AsksAlready = string(view.Changes), view.AsksAlready
	for _, l := range view.AccessLevels {
		out.AccessLevels = append(out.AccessLevels, consentLevelResponse{Level: string(l.Level), Scopes: strings.Fields(mcpoauth.Join(l.Scopes))})
	}
	for _, s := range view.Scopes {
		out.Scopes = append(out.Scopes, consentScopeResponse{Scope: string(s.Scope), Title: s.Title, Write: s.Write, Granted: s.Granted, NotAllowed: s.NotAllowed})
	}
	noStoreJSON(w, http.StatusOK, out)
}

// ApproveConsent serves POST /api/v1/oauth/requests/{id}/approve.
// @Summary      Allow an AI application to connect
// @Description  Records the signed-in user's approval in the session's organization and returns the address the browser goes to: the application's registered redirect URI with a single-use authorization code, the state and the issuer. Scopes the user holds nothing for are not granted. The optional body field kinds names the work the person agrees to give the application; without it, what they agreed to before stays. The connection reads what the person may read, checked at every call; for a person whose role reads all organization data the approval needs a fresh step-up. The body field full_data is ignored. The optional body field finding_details lets it read descriptions, places and evidence of findings, only while the organization allows that for this application. When wide_read_available was true, mcp:read is granted only with the optional body field wide_read set to true. The optional body field access_level is one of the offered access_levels and gives only its scopes; read also takes no work, whatever was agreed before. The connection makes changes in the person's name. The optional body field ask_before_changes set to true makes it ask before each one and false does not; absent, the choice of the person's last connection of this application is kept. For a terminal sign-in (device flow) redirect_to is empty, the terminal receives its tokens when it next polls. Approving always needs a recent sign-in. Audited.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Authorization request id"
// @Success      200  {object}  consentDecisionResponse
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /oauth/requests/{id}/approve [post]
func (h *MCPOAuthHandler) ApproveConsent(w http.ResponseWriter, r *http.Request) {
	requestID, userID, tenantID, ok := consentCaller(r)
	if !ok {
		apierror.NotFound("Authorization request").WriteJSON(w)
		return
	}
	var body approveConsentRequest
	// The body is optional (the older page sends none); a body that is
	// present must be valid JSON.
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			apierror.BadRequest("Invalid request body").WriteJSON(w)
			return
		}
	}
	var kinds []aiagentwork.Kind
	if body.Kinds != nil {
		var err error
		if kinds, err = aiagentwork.ParseKinds(body.Kinds); err != nil {
			h.consentError(w, err)
			return
		}
	}
	to, err := h.svc.ApproveChoice(r.Context(), requestID, userID, tenantID,
		mcpoauthapp.Choice{FindingDetails: body.FindingDetails, WideRead: body.WideRead,
			Level: mcpoauthapp.AccessLevel(body.AccessLevel), Work: kinds, AskBeforeChanges: body.AskBeforeChanges}, oauthActor(r))
	if err != nil {
		h.consentError(w, err)
		return
	}
	noStoreJSON(w, http.StatusOK, consentDecisionResponse{RedirectTo: to})
}

// DenyConsent serves POST /api/v1/oauth/requests/{id}/deny.
// @Summary      Refuse an AI application
// @Description  Records the refusal and returns the address the browser goes to: the application's redirect URI with error=access_denied. Audited.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Authorization request id"
// @Success      200  {object}  consentDecisionResponse
// @Failure      404  {object}  apierror.Error
// @Router       /oauth/requests/{id}/deny [post]
func (h *MCPOAuthHandler) DenyConsent(w http.ResponseWriter, r *http.Request) {
	requestID, userID, tenantID, ok := consentCaller(r)
	if !ok {
		apierror.NotFound("Authorization request").WriteJSON(w)
		return
	}
	to, err := h.svc.Deny(r.Context(), requestID, userID, tenantID, oauthActor(r))
	if err != nil {
		h.consentError(w, err)
		return
	}
	noStoreJSON(w, http.StatusOK, consentDecisionResponse{RedirectTo: to})
}

// RequestPublisherAccess serves POST /api/v1/oauth/requests/{id}/access-request.
// @Summary      Ask the organization to approve an AI application
// @Description  From the consent page of an application the organization has not approved: records a request for administrators to approve the application's publisher (the host of its client metadata document). Everything is taken from the stored authorization request; repeated requests for the same publisher are merged. At most 5 new requests per member per day and 50 waiting per organization. Administrators are notified. Browser sessions only. Audited.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Authorization request id"
// @Success      202  {object}  MCPAccessRequestCreated
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /oauth/requests/{id}/access-request [post]
func (h *MCPOAuthHandler) RequestPublisherAccess(w http.ResponseWriter, r *http.Request) {
	requestID, userID, tenantID, ok := consentCaller(r)
	if !ok {
		apierror.NotFound("Authorization request").WriteJSON(w)
		return
	}
	ar, err := h.svc.RequestAccess(r.Context(), requestID, userID, tenantID, oauthActor(r))
	if err != nil {
		h.consentError(w, err)
		return
	}
	noStoreJSON(w, http.StatusAccepted, MCPAccessRequestCreated{ID: ar.ID.String(), Status: string(mcpoauth.AccessRequestPending)})
}

// AllowPublisher serves POST /api/v1/oauth/requests/{id}/allow-publisher.
// @Summary      Approve an AI application's publisher from the consent page
// @Description  For a caller who may change the organization policy: adds the publisher host of the application behind the authorization request to the organization's approved publishers, closing any waiting request for it, so the caller can continue connecting. Needs a recent sign-in. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path      string  true  "Authorization request id"
// @Success      204
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /oauth/requests/{id}/allow-publisher [post]
func (h *MCPOAuthHandler) AllowPublisher(w http.ResponseWriter, r *http.Request) {
	requestID, userID, tenantID, ok := consentCaller(r)
	if !ok {
		apierror.NotFound("Authorization request").WriteJSON(w)
		return
	}
	if err := h.svc.AllowPublisherFromConsent(r.Context(), requestID, userID, tenantID, oauthActor(r)); err != nil {
		h.consentError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// EnterDeviceCode serves POST /api/v1/oauth/device.
// @Summary      Enter the code a terminal shows
// @Description  A terminal signing in with the device authorization grant shows a short code. The signed-in person enters it here; the request becomes theirs and its id is returned for the consent page, which shows where and when the terminal asked. Every unusable code (malformed, unknown, expired, decided, or entered by someone else) answers the same 404. Attempts are limited per address and per person. Browser sessions only.
// @Tags         MCP
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body enterDeviceCodeRequest true "User code"
// @Success      200  {object}  enterDeviceCodeResponse
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /oauth/device [post]
func (h *MCPOAuthHandler) EnterDeviceCode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	userID, err1 := shared.IDFromString(middleware.GetUserID(ctx))
	tenantID, err2 := shared.IDFromString(middleware.GetTenantID(ctx))
	if middleware.IsAPIKeyAuthenticated(ctx) || err1 != nil || err2 != nil {
		apierror.NotFound("Code").WriteJSON(w)
		return
	}
	var body enterDeviceCodeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	id, err := h.svc.EnterUserCode(ctx, body.UserCode, userID, tenantID)
	if err != nil {
		h.consentError(w, err)
		return
	}
	resp := enterDeviceCodeResponse{RequestID: id.String()}
	if org := h.svc.RequestOrganization(ctx, id, userID); org != nil {
		resp.Org = org.String()
	}
	noStoreJSON(w, http.StatusOK, resp)
}

// codeOrganizationMismatch: the request was made at the own address of an
// organization the session does not work in.
const codeOrganizationMismatch = "organization_mismatch"

func (h *MCPOAuthHandler) consentError(w http.ResponseWriter, err error) {
	if writeStepUpError(w, err) || writeAIAgentWorkError(w, err) {
		return
	}
	switch {
	case errors.Is(err, mcpoauthapp.ErrFullDataStepUp):
		writeStepUpError(w, middleware.ErrStepUpUnavailable)
	case errors.Is(err, mcpoauthapp.ErrUserCodeInvalid):
		apierror.NotFound("Code").WriteJSON(w)
	case errors.Is(err, mcpoauthapp.ErrDeviceFlowDisabled):
		apierror.Forbidden("Your organization does not allow signing in a terminal with a code").WriteJSON(w)
	case errors.Is(err, mcpoauthapp.ErrDetailsNotAvailable):
		apierror.Forbidden("Your organization does not let this application read details of findings now. Reload the page and try again").WriteJSON(w)
	case errors.Is(err, mcpoauthapp.ErrAccessRequestLimit):
		apierror.TooManyRequests("Too many access requests; try again later or ask an administrator directly").WriteJSON(w)
	case errors.Is(err, mcpoauthapp.ErrAccessRequestNotPossible):
		apierror.BadRequest("This application cannot be requested").WriteJSON(w)
	case errors.Is(err, mcpoauthapp.ErrAccessRequestsUnavailable):
		apierror.NotFound("Access requests").WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest(easmValidationMessage(err)).WriteJSON(w)
	case errors.Is(err, mcpoauthapp.ErrNothingToGrant):
		apierror.Forbidden("You have none of the access this application asks for in this organization").WriteJSON(w)
	case errors.Is(err, mcpoauthapp.ErrNameTaken):
		apierror.Forbidden("This application has the name of a member or an AI agent of your organization").WriteJSON(w)
	case errors.Is(err, mcpoauthapp.ErrPolicy):
		apierror.Forbidden("Your organization does not allow this application").WriteJSON(w)
	case errors.Is(err, mcpoauthapp.ErrOrganizationAddress):
		// SECURITY: one sentence whether or not that organization exists.
		apierror.New(http.StatusConflict, codeOrganizationMismatch,
			"You cannot open the organization of this address. Get the right address on the Connect an app page").WriteJSON(w)
	case errors.Is(err, mcpoauthapp.ErrConsentUnavailable):
		apierror.NotFound("Authorization request").WriteJSON(w)
	default:
		h.log.Error("mcp oauth consent", "error", logger.SanitizeError(err))
		apierror.InternalServerError("Could not complete the request").WriteJSON(w)
	}
}
