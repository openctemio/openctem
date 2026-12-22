package handler

// OIDC test sign-in endpoints (design:
// server/docs/architecture/sso-authentication.md, "Test sign-in"): the console
// starts a test and reads its result; the public test form starts the round trip
// on the app's address, and the app's callback sends the browser to the test
// callback, which records the answer without signing anyone in.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// maxSSOTestBody caps the test bodies (a client secret, a code).
const maxSSOTestBody = 32 << 10

// ssoTestRequest is the provider configuration to test, as in the form.
type ssoTestRequest struct {
	Provider         string   `json:"provider"`
	ClientID         string   `json:"client_id"`
	ClientSecret     string   `json:"client_secret"`
	TenantIdentifier string   `json:"tenant_identifier"`
	AllowedDomains   []string `json:"allowed_domains"`
}

// testCaller is the organization and administrator of a console test request;
// ok is false when the refusal has been written.
func (h *SSOHandler) testCaller(w http.ResponseWriter, r *http.Request) (tenantID shared.ID, adminID string, ok bool) {
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	adminUser := middleware.GetAdminUser(r.Context())
	if err != nil || adminUser == nil {
		apierror.Unauthorized("console session required").WriteJSON(w)
		return shared.ID{}, "", false
	}
	return tenantID, adminUser.ID().String(), true
}

// StartTest handles POST /api/v1/admin/tenants/{tenantId}/sso/identity-provider-tests.
// @Summary Start an identity provider sign-in test
// @Description Platform admin console: returns a one-time token (10 minutes), posted to the returned url, that runs a sign-in with the given values and records the result without saving them or signing anyone in. Without client_secret the organization's stored one is used, only for the tenant_identifier it was stored with (400 otherwise).
// @Tags Admin Organization SSO
// @Accept json
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Param body body ssoTestRequest true "Values to test"
// @Success 201 {object} auth.SSOTestStart
// @Failure 400 {object} apierror.Error "Bad Request"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/identity-provider-tests [post]
func (h *SSOHandler) StartTest(w http.ResponseWriter, r *http.Request) {
	tenantID, adminID, ok := h.testCaller(w, r)
	if !ok {
		return
	}
	if h.appURL == "" {
		apierror.Conflict("the public address of the app is not set (APP_URL)").WriteJSON(w)
		return
	}
	var req ssoTestRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSSOTestBody)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	start, err := h.ssoService.StartProviderTest(r.Context(), tenantID, adminID, h.appURL, auth.SSOTestInput{
		Provider: req.Provider, ClientID: req.ClientID, ClientSecret: req.ClientSecret,
		TenantIdentifier: req.TenantIdentifier, AllowedDomains: req.AllowedDomains,
	})
	switch {
	case err == nil:
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusCreated, start)
	case errors.Is(err, auth.ErrSSOTestNotFound):
		apierror.NotFound("organization").WriteJSON(w)
	case errors.Is(err, auth.ErrSSOTestSecretNeeded):
		apierror.BadRequest("enter the client secret to test these values").WriteJSON(w)
	case errors.Is(err, auth.ErrSSOInvalidRedirectURI):
		apierror.Conflict("sign-in does not accept the app's public address as a redirect address (APP_URL)").WriteJSON(w)
	default:
		h.handleAdminError(w, err)
	}
}

// TestResult handles GET /api/v1/admin/tenants/{tenantId}/sso/identity-provider-tests/{test_id}.
// @Summary Read an identity provider sign-in test result
// @Description Platform admin console: the result of a test this administrator started in this organization (status pending until the identity provider answers). 404 for anything else.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Param test_id path string true "Test ID"
// @Success 200 {object} auth.SSOTestResult
// @Failure 404 {object} apierror.Error "Not Found"
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/identity-provider-tests/{test_id} [get]
func (h *SSOHandler) TestResult(w http.ResponseWriter, r *http.Request) {
	tenantID, adminID, ok := h.testCaller(w, r)
	if !ok {
		return
	}
	res, err := h.ssoService.ProviderTestResult(r.Context(), tenantID, adminID, r.PathValue("test_id"))
	if errors.Is(err, auth.ErrSSOTestNotFound) {
		apierror.NotFound("sign-in test").WriteJSON(w)
		return
	}
	if err != nil {
		h.logger.Error("read sign-in test failed", "error", err)
		apierror.InternalServerError("failed to read the sign-in test").WriteJSON(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, res)
}

// ssoTestCookie binds a test to the browser that opened it. It is sent only to
// the test's own routes and never touches a sign-in under way.
const ssoTestCookie = "sso_test_binding"

// testCookie is the binding cookie. Lax: the provider returns with a top-level
// GET. Secure follows the app's address, so a trial install over http works.
func (h *SSOHandler) testCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{ //nolint:gosec // Secure is off only when the app itself is served over http
		Name: ssoTestCookie, Value: value, Path: strings.TrimSuffix(auth.SSOTestPath, "/"), MaxAge: maxAge,
		HttpOnly: true, Secure: strings.HasPrefix(h.appURL, "https://"), SameSite: http.SameSiteLaxMode,
	}
}

// TestLogin handles POST /api/v1/auth/sso-test/{provider} with the form field
// token (public, a form the console posts into a popup; the token never goes in
// a URL). The post comes from the console's origin, so the cross-site check of the
// sign-in routes does not apply: the single-use token is the proof, and opening
// a test changes nothing and signs no one in.
// @Summary Open an identity provider sign-in test
// @Description Public. Consumes the one-time test token (form field token, never in a URL) and sends the browser to the tested identity provider. A bad, used or expired token gets a fixed page.
// @Tags SSO
// @Accept x-www-form-urlencoded
// @Produce html
// @Param provider path string true "Provider"
// @Param token formData string true "One-time test token"
// @Success 303 "To the identity provider"
// @Failure 400 {string} string "Fixed page: the test link is not valid"
// @Router /auth/sso-test/{provider} [post]
func (h *SSOHandler) TestLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLTestForm)
	token := ""
	if err := r.ParseForm(); err == nil {
		token = r.PostForm.Get("token")
	}
	res, err := h.ssoService.BeginProviderTest(r.Context(), r.PathValue("provider"), token)
	if err != nil {
		if !errors.Is(err, auth.ErrSSOTestLinkInvalid) {
			h.logger.Warn("sign-in test could not start", "error", err)
		}
		writeSAMLTestPage(w, http.StatusBadRequest, samlTestPageLinkInvalid)
		return
	}
	if !isSafeIdPRedirect(res.AuthorizationURL) {
		writeSAMLTestPage(w, http.StatusBadRequest, samlTestPageLinkInvalid)
		return
	}
	http.SetCookie(w, h.testCookie(res.BrowserBinding, int(auth.SSOTestTTL.Seconds())))
	// The target is the tested provider's authorization endpoint, built from
	// the administrator's checked values, never from a request value.
	http.Redirect(w, r, res.AuthorizationURL, http.StatusSeeOther) //nolint:gosec // see above
}

// TestCallback handles GET /api/v1/auth/sso-test/{provider}/callback: the app's
// callback sends the browser here when the state is a test's.
// @Summary Finish an identity provider sign-in test
// @Description Public. Checks the provider's answer like a sign-in and records the result for the administrator who started the test. Never sets a session; answers a fixed page that shows nothing from the request.
// @Tags SSO
// @Produce html
// @Param provider path string true "Provider"
// @Param state query string true "The test's state"
// @Param code query string false "Authorization code"
// @Param error query string false "Error code of the provider"
// @Success 200 {string} string "Fixed page: recorded, passed or not"
// @Failure 400 {string} string "Fixed page: the test link is not valid"
// @Router /auth/sso-test/{provider}/callback [get]
func (h *SSOHandler) TestCallback(w http.ResponseWriter, r *http.Request) {
	binding := ""
	if c, err := r.Cookie(ssoTestCookie); err == nil {
		binding = c.Value
	}
	http.SetCookie(w, h.testCookie("", -1))
	q := r.URL.Query()
	err := h.ssoService.CompleteProviderTest(r.Context(), auth.SSOTestCallback{
		Provider: r.PathValue("provider"), State: q.Get("state"), Code: q.Get("code"), Error: q.Get("error"),
		BrowserBinding: binding,
	})
	switch {
	case err == nil:
		writeSAMLTestPage(w, http.StatusOK, samlTestPageDone)
	case errors.Is(err, auth.ErrSSOTestLinkInvalid):
		writeSAMLTestPage(w, http.StatusBadRequest, samlTestPageLinkInvalid)
	default:
		h.logger.Error("sign-in test could not be recorded", "error", err)
		writeSAMLTestPage(w, http.StatusOK, samlTestPageFailed)
	}
}
