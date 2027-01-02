package handler

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	samldom "github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SAMLHandler exposes the SAML 2.0 SP endpoints (RFC-009 9d+9e): the public SP
// metadata an admin registers with their IdP, admin config CRUD, and the
// SP-initiated browser login (login redirect + ACS).
type SAMLHandler struct {
	svc         *auth.SAMLService
	cookieCfg   CookieConfig
	frontendURL string // origin the browser is redirected to after login
	publicURL   string // configured public origin (APP_URL); see baseURL
	audit       *auditsvc.AuditService
	changes     *auth.SSOChangeService
	logger      *logger.Logger
	// refreshTTL is the refresh-cookie lifetime (AUTH_REFRESH_TOKEN_DURATION),
	// the same as every other sign-in path.
	refreshTTL time.Duration
}

// SetRefreshDuration sets the refresh-cookie lifetime from configuration.
func (h *SAMLHandler) SetRefreshDuration(d time.Duration) { h.refreshTTL = d }

// refreshLifetime is the refresh-cookie lifetime: the configured value, or the
// documented default (7 days) when it was not wired.
func (h *SAMLHandler) refreshLifetime() time.Duration {
	if h.refreshTTL > 0 {
		return h.refreshTTL
	}
	return 7 * 24 * time.Hour
}

// SetChangeApproval routes SAML changes made from the platform admin console
// through an owner's approval (RFC-022).
func (h *SAMLHandler) SetChangeApproval(svc *auth.SSOChangeService) {
	h.changes = svc
}

// SetAuditService records SAML config changes in the organization's audit log.
func (h *SAMLHandler) SetAuditService(svc *auditsvc.AuditService) {
	h.audit = svc
}

// SetPublicURL sets the configured public origin (APP_URL) the SP URLs are
// built on. When it is empty or not an absolute http(s) URL, the SAML routes
// refuse: the origin is never taken from a request.
func (h *SAMLHandler) SetPublicURL(publicURL string) {
	h.publicURL = publicURL
}

// NewSAMLHandler creates the handler. cookieCfg + frontendURL drive the
// browser login flow (session cookies + post-login redirect).
func NewSAMLHandler(svc *auth.SAMLService, cookieCfg CookieConfig, frontendURL string, log *logger.Logger) *SAMLHandler {
	return &SAMLHandler{svc: svc, cookieCfg: cookieCfg, frontendURL: frontendURL, logger: log.With("handler", "saml")}
}

// samlRequestCookie is the short-lived cookie that carries the AuthnRequest ID
// so the ACS can bind the response's InResponseTo. It must be SameSite=None +
// Secure because the IdP delivers the response as a cross-site top-level POST
// (Lax cookies are not sent on cross-site POST) — SAML therefore requires HTTPS.
func samlRequestCookieName(key string) string { return "saml_authn_" + key }

// The request-tracking cookie holds the AuthnRequest ID, followed by
// samlForcedSuffix when the request asked for ForceAuthn. Stripping the
// suffix only relaxes the freshness refusal for one's own sign-in: whether
// the session may run sensitive actions depends on the signed AuthnInstant.
const samlForcedSuffix = ".force"

// samlInvitationSuffix ends the request-tracking cookie of a sign-in that was
// started from an invitation (?return=invitation): it then ends on the
// invitation page instead of the start page. Only this fact is kept, never an
// address, so a crafted link cannot choose where the browser goes.
const samlInvitationSuffix = ".invitation"

// samlInvitationPath is the web's invitation page; the invitation itself stays
// in the browser tab.
const samlInvitationPath = "/invitations"

func samlRequestCookieValue(requestID string, forced bool) string {
	if forced {
		return requestID + samlForcedSuffix
	}
	return requestID
}

func parseSAMLRequestCookie(v string) (requestID string, forced bool) {
	if id, ok := strings.CutSuffix(v, samlForcedSuffix); ok {
		return id, true
	}
	return v, false
}

// samlRequestIDsFromCookie returns the AuthnRequest ID the request-tracking
// cookie carries (none without the cookie) and whether that request asked for
// ForceAuthn. An empty ID is no ID: it would match a response that answers no
// request (an unsolicited one), and only a real ID binds the response.
func samlRequestIDsFromCookie(r *http.Request, key string) ([]string, bool) {
	c, err := r.Cookie(samlRequestCookieName(key))
	if err != nil || c.Value == "" {
		return nil, false
	}
	id, forced := parseSAMLRequestCookie(strings.TrimSuffix(c.Value, samlInvitationSuffix))
	if id == "" {
		return nil, false
	}
	return []string{id}, forced
}

// landingURL is where the browser goes after a sign-in with the connection.
func (h *SAMLHandler) landingURL(r *http.Request, key string) string {
	if c, err := r.Cookie(samlRequestCookieName(key)); err == nil && strings.HasSuffix(c.Value, samlInvitationSuffix) {
		return strings.TrimSuffix(h.frontendURL, "/") + samlInvitationPath
	}
	return h.frontendURL
}

// isTrueParam reads a boolean query parameter ("true" or "1").
func isTrueParam(v string) bool { return v == "true" || v == "1" }

// The cookies of the page before an address an organization entered. The API
// serves SAML over HTTPS only, so both carry the __Host- prefix: no other host
// of the domain can set them.
const (
	// samlLeavingCookie: the page was shown for the sign-in under way.
	samlLeavingCookie = "__Host-saml_leaving"
	// leftCookie: the addresses this browser signed in through. The web reads
	// and sets the same cookie for the other providers.
	leftCookie = "__Host-sso_left"
)

// maxShortName is more than any organization's short name.
const maxShortName = 100

// samlLoginResponse answers POST /auth/saml/{connection}/login: the page to
// show first, or where the browser goes.
type samlLoginResponse struct {
	Leave *auth.LeavingPage `json:"leave,omitempty"`
	URL   string            `json:"url,omitempty"`
}

// samlLoginRequest is its body.
type samlLoginRequest struct {
	Confirmed bool `json:"confirmed"`
}

// beginLogin starts the sign-in and sets its cookies, or returns the page to
// show first and sets none.
func (h *SAMLHandler) beginLogin(w http.ResponseWriter, r *http.Request, confirmed bool) (samlLoginResponse, error) {
	key := chi.URLParam(r, "connection")
	forceAuthn := isTrueParam(r.URL.Query().Get("reauth"))
	base, ok := h.baseURL()
	if !ok {
		return samlLoginResponse{}, errSAMLPublicURLUnset
	}
	in := auth.LeavingInput{Confirmed: confirmed, ShortName: r.URL.Query().Get("org")}
	if c, err := r.Cookie(leftCookie); err == nil {
		in.Left = c.Value
	}
	login, err := h.svc.Login(r.Context(), key, base, forceAuthn, in)
	if err != nil {
		return samlLoginResponse{}, err
	}
	if login.Leave != nil {
		return samlLoginResponse{Leave: login.Leave}, nil
	}
	// The target is the tenant-configured IdP SSO URL (never a request
	// value), so a relative-path allowlist does not apply; still refuse
	// anything that is not an absolute http(s) URL with a host.
	if !isSafeIdPRedirect(login.RedirectURL) {
		return samlLoginResponse{}, errors.New("idp sso url is not an absolute http(s) URL")
	}
	tracking := samlRequestCookieValue(login.RequestID, forceAuthn)
	if fromInvitation(r) {
		tracking += samlInvitationSuffix
	}
	setSAMLAttemptCookie(w, samlRequestCookieName(key), tracking, 300)
	// Also when empty: an earlier attempt's value must not outlive it.
	if login.Leaving != "" {
		setSAMLAttemptCookie(w, samlLeavingCookie, login.Leaving, int(auth.LeavingAttemptTTL.Seconds()))
	} else if _, err := r.Cookie(samlLeavingCookie); err == nil {
		setSAMLAttemptCookie(w, samlLeavingCookie, "", -1)
	}
	return samlLoginResponse{URL: login.RedirectURL}, nil
}

// fromInvitation reports whether the sign-in was started from an invitation.
func fromInvitation(r *http.Request) bool { return r.URL.Query().Get("return") == "invitation" }

// setSAMLAttemptCookie sets a cookie the identity provider's answer needs.
// SameSite=None: that answer is a cross-site POST.
func setSAMLAttemptCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // see above: SameSite=None is the SAML POST binding's need
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode,
	})
}

// Login handles GET /api/v1/auth/saml/{connection}/login — SP-initiated
// login. {connection} is the connection id, or the frozen legacy key of a
// configuration older than connection ids (deprecated, logged).
//
// When the organization entered the address itself, the browser goes to the
// web's /leave page instead. Nothing in this address skips that page: a link
// could carry it.
func (h *SAMLHandler) Login(w http.ResponseWriter, r *http.Request) {
	res, err := h.beginLogin(w, r, false)
	if err != nil {
		h.redirectWithError(w, r, err)
		return
	}
	if res.Leave == nil {
		http.Redirect(w, r, res.URL, http.StatusFound)
		return
	}
	dest := strings.TrimSuffix(h.frontendURL, "/") + "/leave?connection=" + url.QueryEscape(chi.URLParam(r, "connection"))
	if isTrueParam(r.URL.Query().Get("reauth")) {
		dest += "&reauth=1"
	}
	if fromInvitation(r) {
		dest += "&return=invitation"
	}
	// What the person typed; the page shows it only when the API gives it back.
	if org := r.URL.Query().Get("org"); org != "" && len(org) <= maxShortName {
		dest += "&org=" + url.QueryEscape(org)
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

// StartLogin handles POST /api/v1/auth/saml/{connection}/login, which the
// web's /leave page calls: it answers what the page shows, and after Continue
// (confirmed) starts the sign-in. The route refuses requests from other sites.
// @Summary Start a SAML sign-in from the page before it
// @Description Public, same origin only. Answers leave (the host, and the organization as this browser may see it) when the organization entered the address and the person has not confirmed it, or url, the identity provider's address, and sets the sign-in's cookies.
// @Tags Auth
// @Accept json
// @Produce json
// @Param connection path string true "SAML connection address key"
// @Param reauth query string false "1 asks the identity provider to authenticate again"
// @Param return query string false "invitation returns to the invitation page"
// @Param org query string false "The organization's short name as typed; shown back only when it is this connection's"
// @Param body body samlLoginRequest true "Whether the person pressed Continue"
// @Success 200 {object} samlLoginResponse
// @Failure 400 {object} apierror.Error
// @Router /auth/saml/{connection}/login [post]
func (h *SAMLHandler) StartLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	limitBody(w, r)
	var req samlLoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	res, err := h.beginLogin(w, r, req.Confirmed)
	if err != nil {
		// One answer: nothing says whether the connection exists.
		h.logger.Warn("saml login could not start", "error", err)
		apierror.New(http.StatusBadRequest, codeSAMLFailed, "Single sign-on could not be started.").WriteJSON(w)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// isSafeIdPRedirect reports whether u is an absolute http or https URL with a
// host and no embedded credentials or control characters.
func isSafeIdPRedirect(u string) bool {
	if strings.ContainsAny(u, "\\\r\n\t") {
		return false
	}
	p, err := url.Parse(u)
	if err != nil || p.Host == "" || p.User != nil {
		return false
	}
	return p.Scheme == "https" || p.Scheme == "http"
}

// ACS handles POST /api/v1/auth/saml/{connection}/acs — the IdP posts the SAML
// response here. On success it establishes the session cookies and redirects
// the browser to the frontend. A refusal redirects to /login?error=<code>
// with a code from a fixed list (awaiting_approval, no_seat,
// domain_not_allowed, saml_ask_admin, use_console, saml_failed, ...); the
// specific SAML failure stays in the log. saml_ask_admin is the one answer to a
// person the organization does not let in.
func (h *SAMLHandler) ACS(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "connection")

	possibleRequestIDs, forcedAuthn := samlRequestIDsFromCookie(r, key)
	// Clear the single-use request cookie regardless of the outcome.
	http.SetCookie(w, &http.Cookie{
		Name: samlRequestCookieName(key), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode,
	})
	leaving := ""
	if c, err := r.Cookie(samlLeavingCookie); err == nil {
		leaving = c.Value
		setSAMLAttemptCookie(w, samlLeavingCookie, "", -1)
	}

	base, ok := h.baseURL()
	if !ok {
		h.redirectWithError(w, r, errSAMLPublicURLUnset)
		return
	}

	// A SAML response is a few KB; cap the form body the service parses.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	// A response to a sign-in test is checked like a sign-in and recorded
	// for the administrator; it never signs anyone in.
	handled, terr := h.svc.CompleteTest(r.Context(), key, base, r, possibleRequestIDs)
	if handled {
		if terr != nil {
			h.logger.Error("saml sign-in test could not be recorded", "error", terr)
			writeSAMLTestPage(w, http.StatusOK, samlTestPageFailed)
			return
		}
		writeSAMLTestPage(w, http.StatusOK, samlTestPageDone)
		return
	}

	result, err := h.svc.ACS(auth.WithClientInfo(r.Context(), getClientIP(r), r.UserAgent()), key, base, r, possibleRequestIDs, forcedAuthn)
	if err != nil {
		h.redirectWithError(w, r, err)
		return
	}

	// Establish the session: refresh (httpOnly) + access + tenant cookies, the
	// same contract the local-login and OAuth flows use.
	SetRefreshTokenCookie(w, result.RefreshToken, time.Now().Add(h.refreshLifetime()), h.cookieCfg)
	SetAccessTokenCookie(w, result.AccessToken, time.Now().Add(time.Duration(result.ExpiresIn)*time.Second), h.cookieCfg)
	SetTenantCookie(w, result.TenantID, result.TenantSlug, "", h.cookieCfg)

	if left := h.svc.LeftAfter(r.Context(), key, leaving); left != "" {
		http.SetCookie(w, &http.Cookie{
			Name: leftCookie, Value: left, Path: "/", MaxAge: int(auth.LeftTTL.Seconds()),
			HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		})
	}

	http.Redirect(w, r, h.landingURL(r, key), http.StatusFound)
}

// redirectWithError sends the browser back to the frontend login page with a
// login error code (auth_error_codes.go). The code is one of a fixed list the
// web translates; the specific SAML failure stays in the log.
func (h *SAMLHandler) redirectWithError(w http.ResponseWriter, r *http.Request, err error) {
	h.logger.Warn("saml login failed", "error", err)
	dest := strings.TrimSuffix(h.frontendURL, "/") + "/login?error=" + samlLoginErrorCode(err)
	http.Redirect(w, r, dest, http.StatusFound)
}

// errSAMLPublicURLUnset refuses SAML sign-in when the deployment has no
// configured public origin. The log names the setting; the browser gets the
// generic SAML failure code.
var errSAMLPublicURLUnset = errors.New("saml: the public URL of the API is not configured (set APP_URL)")

// baseURL is the deployment origin (scheme://host) the SP URLs are built
// on: entity ID, ACS URL, and the audience, recipient and destination an
// assertion must carry. It comes from configuration only (SetPublicURL).
//
// Nothing of the request takes part. A Host or X-Forwarded-Host header chose
// the audience the SP checks when the origin was derived from the request,
// so an assertion issued to another service provider at the same IdP could
// be replayed here. Without a configured origin there is no SAML: sign-in
// and the ACS are refused and the metadata route answers 409.
func (h *SAMLHandler) baseURL() (string, bool) {
	return originOf(h.publicURL)
}

// originOf returns scheme://host[:port] of an absolute http(s) URL.
func originOf(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	return u.Scheme + "://" + u.Host, true
}

func fromTrustedProxy(r *http.Request, trusted *httpsec.TrustedProxySet) bool {
	if trusted == nil || trusted.IsEmpty() {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && trusted.Contains(ip)
}

// Metadata handles GET /api/v1/auth/saml/{connection}/metadata (public).
func (h *SAMLHandler) Metadata(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "connection")
	base, ok := h.baseURL()
	if !ok {
		apierror.FromCode(apierror.CodeSAMLPublicURLUnset).WriteJSON(w)
		return
	}
	xmlStr, err := h.svc.Metadata(r.Context(), key, base)
	if err != nil {
		apierror.NotFound("tenant").WriteJSON(w)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xmlStr))
}

// samlConfigView is the admin read/write shape (the IdP certificate is public).
type samlConfigView struct {
	// ID is the connection (read-only).
	ID             string      `json:"id"`
	IDPEntityID    string      `json:"idp_entity_id"`
	IDPSSOURL      string      `json:"idp_sso_url"`
	IDPCertificate string      `json:"idp_certificate"`
	AllowedDomains []string    `json:"allowed_domains"`
	DefaultRole    rolekey.Key `json:"default_role" swaggertype:"string"`
	AutoProvision  bool        `json:"auto_provision"`
	Enabled        bool        `json:"enabled"`
	// CertificateNotAfter is when the IdP certificate expires (RFC 3339);
	// empty when it does not parse.
	CertificateNotAfter string `json:"certificate_not_after,omitempty"`
	// LegacyEmailMatch: the email still finds an account when the identity
	// provider sends no persistent NameID. False for every configuration
	// (only an operator can set it in the database); the next save clears it.
	LegacyEmailMatch bool `json:"legacy_email_match"`
}

func toSAMLConfigView(p *samldom.SAMLProvider) samlConfigView {
	v := samlConfigView{
		ID:             p.ID().String(),
		IDPEntityID:    p.IDPEntityID(),
		IDPSSOURL:      p.IDPSSOURL(),
		IDPCertificate: p.IDPCertificate(),
		AllowedDomains: p.AllowedDomains(),
		DefaultRole:    rolekey.Key(p.DefaultRole()),
		AutoProvision:  p.AutoProvision(),
		Enabled:        p.Enabled(),

		LegacyEmailMatch: p.LegacyEmailMatch(),
	}
	if na := auth.CertificateNotAfter(p.IDPCertificate()); !na.IsZero() {
		v.CertificateNotAfter = na.UTC().Format(time.RFC3339)
	}
	return v
}

// GetConfig handles GET /api/v1/settings/saml (JWT admin).
// @Summary Get an organization's SAML config
// @Description Platform admin console: runs against the organization in the path.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/saml [get]
func (h *SAMLHandler) GetConfig(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("invalid tenant context").WriteJSON(w)
		return
	}
	p, err := h.svc.GetConfig(r.Context(), tenantID)
	if err != nil {
		if errors.Is(err, samldom.ErrNotFound) {
			apierror.NotFound("SAML configuration").WriteJSON(w)
			return
		}
		h.logger.Error("get saml config failed", "error", err)
		apierror.InternalServerError("failed to load SAML configuration").WriteJSON(w)
		return
	}
	writeJSON(w, http.StatusOK, toSAMLConfigView(p))
}

// SetConfig handles PUT /api/v1/settings/saml (JWT admin).
// @Summary Set an organization's SAML config
// @Description Platform admin console: runs against the organization in the path. When the organization has an owner, the change is stored as pending (202, SSOChangeResponse) and takes effect only after an owner approves it; an organization without an owner yet gets it applied directly (200). With enabled_unchanged true, enabled is ignored and the connection stays on or off as it is; 404 when there is none.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/saml [put]
func (h *SAMLHandler) SetConfig(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("invalid tenant context").WriteJSON(w)
		return
	}
	var body struct {
		samlConfigView
		// EnabledUnchanged leaves the connection on or off as it is and ignores
		// Enabled: a form may have been read before the connection was turned off.
		EnabledUnchanged bool `json:"enabled_unchanged"`
	}
	if derr := json.NewDecoder(r.Body).Decode(&body); derr != nil {
		apierror.BadRequest("invalid JSON body").WriteJSON(w)
		return
	}
	in := auth.SAMLConfigInput{
		IDPEntityID:    body.IDPEntityID,
		IDPSSOURL:      body.IDPSSOURL,
		IDPCertificate: body.IDPCertificate,
		AllowedDomains: body.AllowedDomains,
		DefaultRole:    string(body.DefaultRole),
		AutoProvision:  body.AutoProvision,
		Enabled:        body.Enabled,

		EnabledUnchanged: body.EnabledUnchanged,
	}

	// Read it first so the owners are told whether it was added, or turned on
	// or off. An error other than "none yet" is not a new connection.
	before, berr := h.svc.GetConfig(r.Context(), tenantID)

	// From the platform admin console the change waits for an owner of the
	// organization, unless it has no owner yet (then SubmitSAML applies it).
	var p *samldom.SAMLProvider
	if by := ssoChangeRequester(r); by != nil {
		if h.changes == nil {
			writeSSOChangeApprovalUnavailable(w)
			return
		}
		res, serr := h.changes.SubmitSAML(r.Context(), tenantID, in, *by)
		if serr != nil {
			h.writeSetError(w, serr)
			return
		}
		if !res.Applied {
			writeSSOChangePending(w, r, h.audit, h.logger, res.Change)
			return
		}
		p, err = h.svc.GetConfig(r.Context(), tenantID)
	} else {
		p, err = h.svc.UpsertConfig(r.Context(), tenantID, in)
	}
	if err != nil {
		h.writeSetError(w, err)
		return
	}
	logOrgSSOEvent(r.Context(), h.audit, h.logger, r, auditsvc.NewSuccessEvent(audit.ActionSSOSAMLConfigUpdated, audit.ResourceTypeSAMLConfig, p.ID().String()).
		WithResourceName(p.IDPEntityID()).
		WithMessage("SAML single sign-on configuration saved").
		WithMetadata("idp_entity_id", p.IDPEntityID()).
		WithMetadata("idp_sso_url", p.IDPSSOURL()).
		WithMetadata("idp_certificate_sha256", certificateFingerprint(p.IDPCertificate())).
		WithMetadata("allowed_domains", p.AllowedDomains()).
		WithMetadata("default_role", rolekey.Shown(p.DefaultRole())).
		WithMetadata("auto_provision", p.AutoProvision()).
		WithMetadata("enabled", p.Enabled()))
	action := auth.ConnectionChanged
	switch {
	case berr == nil && before != nil:
		action = auth.ActionOfUpdate(before.Enabled(), p.Enabled())
	case errors.Is(berr, samldom.ErrNotFound):
		action = auth.ConnectionAdded
	}
	tellOwners(r, h.changes, auth.ConnectionChange{Action: action, Provider: auth.ConnectionProviderSAML})
	writeJSON(w, http.StatusOK, toSAMLConfigView(p))
}

func (h *SAMLHandler) writeSetError(w http.ResponseWriter, err error) {
	if WriteFeatureDenied(w, err) {
		return
	}
	if errors.Is(err, identityprovider.ErrLastConnection) {
		apierror.FromCode(apierror.CodeLastSSOConnection).WriteJSON(w)
		return
	}
	if errors.Is(err, ssolock.ErrLocked) {
		apierror.FromCode(apierror.CodeSSOLocked).WriteJSON(w)
		return
	}
	if errors.Is(err, shared.ErrValidation) {
		apierror.BadRequest("invalid SAML configuration").WriteJSON(w)
		return
	}
	if errors.Is(err, samldom.ErrNotFound) {
		apierror.NotFound("SAML configuration").WriteJSON(w)
		return
	}
	h.logger.Error("set saml config failed", "error", err)
	apierror.InternalServerError("failed to save SAML configuration").WriteJSON(w)
}

// DeleteConfig handles DELETE /api/v1/settings/saml (JWT admin).
// @Summary Delete an organization's SAML config
// @Description Platform admin console: runs against the organization in the path.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/saml [delete]
func (h *SAMLHandler) DeleteConfig(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("invalid tenant context").WriteJSON(w)
		return
	}
	if err := h.svc.DeleteConfig(r.Context(), tenantID); err != nil {
		if errors.Is(err, identityprovider.ErrLastConnection) {
			apierror.FromCode(apierror.CodeLastSSOConnection).WriteJSON(w)
			return
		}
		h.logger.Error("delete saml config failed", "error", err)
		apierror.InternalServerError("failed to delete SAML configuration").WriteJSON(w)
		return
	}
	logOrgSSOEvent(r.Context(), h.audit, h.logger, r, auditsvc.NewSuccessEvent(audit.ActionSSOSAMLConfigDeleted, audit.ResourceTypeSAMLConfig, tenantID.String()).
		WithMessage("SAML single sign-on configuration deleted"))
	tellOwners(r, h.changes, auth.ConnectionChange{Action: auth.ConnectionRemoved, Provider: auth.ConnectionProviderSAML})
	w.WriteHeader(http.StatusNoContent)
}

// samlIdPMetadataRequest names the IdP metadata to read: the IdP's metadata
// URL (https) or the metadata document itself, exactly one.
type samlIdPMetadataRequest struct {
	MetadataURL string `json:"metadata_url"`
	MetadataXML string `json:"metadata_xml"`
}

// samlIdPMetadataCertificate is one unexpired signing certificate read from
// the metadata.
type samlIdPMetadataCertificate struct {
	PEM      string `json:"pem"`
	Subject  string `json:"subject"`
	NotAfter string `json:"not_after"`
	SHA256   string `json:"sha256"`
}

// samlIdPMetadataView is the IdP side of a SAML configuration read from
// metadata. idp_certificate is the certificates joined as the configuration
// stores them, ready for the save call.
type samlIdPMetadataView struct {
	IDPEntityID    string                       `json:"idp_entity_id"`
	IDPSSOURL      string                       `json:"idp_sso_url"`
	IDPSSOBinding  string                       `json:"idp_sso_binding"`
	IDPCertificate string                       `json:"idp_certificate"`
	Certificates   []samlIdPMetadataCertificate `json:"certificates"`
}

// maxSAMLIdPMetadataRequest bounds the JSON body: the document (at most
// auth.MaxIdPMetadataBytes) can grow when escaped as a JSON string.
const maxSAMLIdPMetadataRequest = 2*auth.MaxIdPMetadataBytes + 4096

// samlRefusalDetailReason is the error detail naming why metadata was refused.
const samlRefusalDetailReason = "reason"

// ImportIdPMetadata handles POST /api/v1/admin/tenants/{tenantId}/sso/saml/idp-metadata.
// It reads the IdP side of a SAML configuration from the IdP's metadata URL or
// an uploaded metadata document and returns it. Nothing is stored: the
// administrator saves through PUT /sso/saml, which waits for an owner.
// @Summary Read an identity provider's SAML metadata
// @Description Platform admin console: reads the entity ID, sign-in URL and signing certificates from the IdP's federation metadata (URL or document) for the SAML form. Stores nothing.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/saml/idp-metadata [post]
func (h *SAMLHandler) ImportIdPMetadata(w http.ResponseWriter, r *http.Request) {
	if _, err := shared.IDFromString(middleware.MustGetTenantID(r.Context())); err != nil {
		apierror.Unauthorized("invalid tenant context").WriteJSON(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLIdPMetadataRequest)
	var body samlIdPMetadataRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apierror.BadRequest("invalid JSON body").WriteJSON(w)
		return
	}
	md, err := h.svc.ImportIdPMetadata(r.Context(), auth.IdPMetadataImportInput{URL: body.MetadataURL, XML: body.MetadataXML})
	if err != nil {
		var me *auth.SAMLMetadataError
		if errors.As(err, &me) {
			code, shown := samlMetadataRefusalForResponse(me.Reason, strings.TrimSpace(body.MetadataURL) != "")
			h.logger.Info("saml idp metadata refused", "reason", me.Reason)
			apierror.FromCode(code).WithDetails(map[string]any{samlRefusalDetailReason: shown}).WriteJSON(w)
			return
		}
		h.logger.Error("read saml idp metadata failed", "error", err)
		apierror.InternalServerError("failed to read the metadata").WriteJSON(w)
		return
	}
	view := samlIdPMetadataView{
		IDPEntityID:    md.EntityID,
		IDPSSOURL:      md.SSOURL,
		IDPSSOBinding:  md.SSOBinding,
		IDPCertificate: md.CertificatesPEM(),
		Certificates:   make([]samlIdPMetadataCertificate, 0, len(md.Certificates)),
	}
	for _, c := range md.Certificates {
		view.Certificates = append(view.Certificates, samlIdPMetadataCertificate{
			PEM: c.PEM, Subject: c.Subject, NotAfter: c.NotAfter.Format(time.RFC3339), SHA256: c.SHA256,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, view)
}

// samlSPMetadataView is the organization's SP metadata for download, with the
// connection's addresses: the console shows these, never builds its own.
type samlSPMetadataView struct {
	Filename string `json:"filename"`
	XML      string `json:"xml"`
	// BaseURL is the public origin the SP URLs are built on (APP_URL).
	BaseURL string `json:"base_url"`
	// HasAddress is false while the organization has neither a SAML
	// configuration nor a created address (POST .../sso/saml/address); the
	// other fields are then empty.
	HasAddress bool `json:"has_address"`
	// ConnectionKey is the key in every address: the connection id, or the
	// frozen legacy key of an older connection.
	ConnectionKey string `json:"connection_key"`
	EntityID      string `json:"entity_id"`
	ACSURL        string `json:"acs_url"`
	LoginURL      string `json:"login_url"`
	// Legacy: the connection still uses the address it had before addresses
	// were keyed by connection id (deprecated).
	Legacy bool `json:"legacy"`
}

// SPMetadata handles GET /api/v1/admin/tenants/{tenantId}/sso/saml/sp-metadata.
// It returns the organization's SP metadata (the file to upload in the IdP's
// SAML application), built on the configured public origin only: the console
// reaches the API through its own site, so the request's host is not the
// address the IdP must post to.
// @Summary Download an organization's SAML service provider metadata
// @Description Platform admin console: the SP metadata XML built on APP_URL. 409 SAML_PUBLIC_URL_UNSET when APP_URL is not set.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/saml/sp-metadata [get]
func (h *SAMLHandler) SPMetadata(w http.ResponseWriter, r *http.Request) {
	h.writeSPMetadata(w, r, false)
}

// ReserveAddress handles POST /api/v1/admin/tenants/{tenantId}/sso/saml/address.
// It creates the SAML address of an organization that has no configuration
// yet (the connection id its first configuration takes), so the
// administrator can register it at the IdP before saving; an organization
// that already has one gets it back unchanged. Console write: step-up and
// audit at the route.
// @Summary Create an organization's SAML address
// @Description Platform admin console: reserves the SAML connection id and returns the SP metadata and addresses built on APP_URL. 409 SAML_PUBLIC_URL_UNSET when APP_URL is not set.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/saml/address [post]
func (h *SAMLHandler) ReserveAddress(w http.ResponseWriter, r *http.Request) {
	h.writeSPMetadata(w, r, true)
}

func (h *SAMLHandler) writeSPMetadata(w http.ResponseWriter, r *http.Request, reserve bool) {
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("invalid tenant context").WriteJSON(w)
		return
	}
	base, ok := originOf(h.publicURL)
	if !ok {
		apierror.FromCode(apierror.CodeSAMLPublicURLUnset).WriteJSON(w)
		return
	}
	read := h.svc.SPMetadataForTenant
	if reserve {
		read = h.svc.ReserveAddress
	}
	doc, addr, err := read(r.Context(), tenantID, base)
	w.Header().Set("Cache-Control", "no-store")
	if errors.Is(err, auth.ErrSAMLNoAddress) {
		// No configuration and no address yet: nothing to register.
		writeJSON(w, http.StatusOK, samlSPMetadataView{BaseURL: base})
		return
	}
	if err != nil {
		apierror.NotFound("organization").WriteJSON(w)
		return
	}
	writeJSON(w, http.StatusOK, samlSPMetadataView{
		Filename:      "openctem-saml-" + addr.Key + "-sp-metadata.xml",
		XML:           doc,
		BaseURL:       base,
		HasAddress:    true,
		ConnectionKey: addr.Key,
		EntityID:      addr.EntityID,
		ACSURL:        addr.ACSURL,
		LoginURL:      addr.LoginURL,
		Legacy:        addr.Legacy,
	})
}

// samlMetadataRefusalForResponse picks the API code and the reason shown for
// a refused metadata import. A fetched URL must not tell the caller whether
// the host answered, or what it answered (a probe of internal hosts):
// unreachable, malformed and not-metadata are one reason there; the detail
// stays in the server log. A pasted document is the admin's own, so its
// reason is shown.
func samlMetadataRefusalForResponse(reason string, fromURL bool) (code apierror.Code, shown string) {
	if reason == auth.SAMLMetadataReasonUnreachable ||
		(fromURL && (reason == auth.SAMLMetadataReasonMalformed || reason == auth.SAMLMetadataReasonNotMetadata)) {
		return apierror.CodeSAMLMetadataUnreachable, auth.SAMLMetadataReasonUnreachable
	}
	return apierror.CodeSAMLMetadataInvalid, reason
}
