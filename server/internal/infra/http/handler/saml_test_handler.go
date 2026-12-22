package handler

// SAML test sign-in endpoints (design: server/docs/architecture/saml-sso.md,
// "Test sign-in"): the console starts a test and reads its result; the public
// test form starts the identity provider round trip on the app's address; the
// ACS finishes it (SAMLHandler.ACS) without signing anyone in.

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// maxSAMLTestRequest caps the test request body (certificates included).
const maxSAMLTestRequest = 256 << 10

// maxSAMLTestForm caps the public test form (one token field).
const maxSAMLTestForm = 4 << 10

// samlTestRequest is the identity provider side to test; all empty tests the
// saved configuration.
type samlTestRequest struct {
	IDPEntityID    string `json:"idp_entity_id"`
	IDPSSOURL      string `json:"idp_sso_url"`
	IDPCertificate string `json:"idp_certificate"`
}

// StartTest handles POST /api/v1/admin/tenants/{tenantId}/sso/saml-tests.
// @Summary Start a SAML sign-in test
// @Description Platform admin console: returns a one-time token (10 minutes), posted to the returned url, that runs a SAML sign-in with the given identity provider values (or the saved ones) and records the result without signing anyone in. 409 SAML_PUBLIC_URL_UNSET when APP_URL is not set; 404 before the organization has a SAML address.
// @Tags Admin Organization SSO
// @Accept json
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Param body body samlTestRequest true "Identity provider values to test"
// @Success 201 {object} auth.SAMLTestStart
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/saml-tests [post]
func (h *SAMLHandler) StartTest(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("invalid tenant context").WriteJSON(w)
		return
	}
	adminUser := middleware.GetAdminUser(r.Context())
	if adminUser == nil {
		apierror.Unauthorized("console session required").WriteJSON(w)
		return
	}
	base, ok := h.baseURL()
	if !ok {
		apierror.FromCode(apierror.CodeSAMLPublicURLUnset).WriteJSON(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLTestRequest)
	var body samlTestRequest
	if derr := json.NewDecoder(r.Body).Decode(&body); derr != nil {
		apierror.BadRequest("invalid JSON body").WriteJSON(w)
		return
	}
	start, err := h.svc.StartTest(r.Context(), tenantID, adminUser.ID().String(), base, auth.SAMLTestInput{
		IDPEntityID: body.IDPEntityID, IDPSSOURL: body.IDPSSOURL, IDPCertificate: body.IDPCertificate,
	})
	switch {
	case err == nil:
	case errors.Is(err, auth.ErrSAMLNoAddress):
		apierror.NotFound("SAML address").WriteJSON(w)
		return
	case errors.Is(err, auth.ErrSAMLTestNoTrust):
		apierror.BadRequest("add the identity provider's metadata before testing").WriteJSON(w)
		return
	case errors.Is(err, shared.ErrValidation): //errmap:ok same fixed answer as saving the SAML configuration
		apierror.BadRequest("invalid SAML configuration").WriteJSON(w)
		return
	case errors.Is(err, auth.ErrSAMLTenantNotFound), errors.Is(err, auth.ErrSAMLTestNotFound):
		apierror.NotFound("organization").WriteJSON(w)
		return
	default:
		h.logger.Error("start saml sign-in test failed", "error", err)
		apierror.InternalServerError("failed to start the sign-in test").WriteJSON(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, start)
}

// TestResult handles GET /api/v1/admin/tenants/{tenantId}/sso/saml-tests/{test_id}.
// @Summary Read a SAML sign-in test result
// @Description Platform admin console: the result of a test this administrator started in this organization (status pending until the identity provider answers). 404 for anything else.
// @Tags Admin Organization SSO
// @Produce json
// @Param tenantId path string true "Organization ID"
// @Param test_id path string true "Test ID"
// @Success 200 {object} auth.SAMLTestResult
// @Security BearerAuth
// @Router /admin/tenants/{tenantId}/sso/saml-tests/{test_id} [get]
func (h *SAMLHandler) TestResult(w http.ResponseWriter, r *http.Request) {
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("invalid tenant context").WriteJSON(w)
		return
	}
	adminUser := middleware.GetAdminUser(r.Context())
	if adminUser == nil {
		apierror.Unauthorized("console session required").WriteJSON(w)
		return
	}
	res, err := h.svc.TestResult(r.Context(), tenantID, adminUser.ID().String(), chi.URLParam(r, "test_id"))
	if errors.Is(err, auth.ErrSAMLTestNotFound) {
		apierror.NotFound("sign-in test").WriteJSON(w)
		return
	}
	if err != nil {
		h.logger.Error("read saml sign-in test failed", "error", err)
		apierror.InternalServerError("failed to read the sign-in test").WriteJSON(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, res)
}

// TestLogin handles POST /api/v1/auth/saml/{connection}/test with the form
// field token (public, a form the console posts into a popup; the token never
// goes in a URL, so no log or Referer carries it). It consumes the token,
// sets the same request-tracking cookie a sign-in sets and sends the browser
// to the identity provider. The token is single use and short-lived.
// @Summary Open a SAML sign-in test
// @Description Public. Consumes the one-time test token (form field token, never in a URL) and sends the browser to the tested identity provider. A bad, used or expired token gets a fixed page.
// @Tags Auth
// @Accept x-www-form-urlencoded
// @Produce html
// @Param connection path string true "SAML connection address key"
// @Param token formData string true "One-time test token"
// @Success 303 "To the identity provider"
// @Failure 400 {string} string "Fixed page: the test link is not valid"
// @Router /auth/saml/{connection}/test [post]
func (h *SAMLHandler) TestLogin(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "connection")
	w.Header().Set("Referrer-Policy", "no-referrer")
	base, ok := h.baseURL()
	if !ok {
		writeSAMLTestPage(w, http.StatusConflict, samlTestPageLinkInvalid)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLTestForm)
	token := ""
	if perr := r.ParseForm(); perr == nil {
		token = r.PostForm.Get("token")
	}
	redirectURL, requestID, err := h.svc.BeginTest(r.Context(), key, base, token)
	if err != nil {
		if !errors.Is(err, auth.ErrSAMLTestLinkInvalid) {
			h.logger.Warn("saml sign-in test could not start", "error", err)
		}
		writeSAMLTestPage(w, http.StatusBadRequest, samlTestPageLinkInvalid)
		return
	}
	if !isSafeIdPRedirect(redirectURL) {
		writeSAMLTestPage(w, http.StatusBadRequest, samlTestPageLinkInvalid)
		return
	}
	// SameSite=None is required: the identity provider posts the response
	// cross-site. The cookie is Secure and HttpOnly and lives 5 minutes.
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // see above: SameSite=None is the SAML POST binding's need
		Name:     samlRequestCookieName(key),
		Value:    samlRequestCookieValue(requestID, false),
		Path:     "/",
		MaxAge:   300,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	})
	// The target is the tested identity provider's sign-in URL from the
	// administrator's test (validated when the test started and checked by
	// isSafeIdPRedirect above), never a request value.
	http.Redirect(w, r, redirectURL, http.StatusSeeOther) //nolint:gosec // see above
}

// The test pages are fixed English text (served by the API, outside the web
// app's translations); they show nothing from the request or the response.
const (
	samlTestPageDone        = "Sign-in test finished. Go back to the console to see the result; you can close this window."
	samlTestPageFailed      = "The sign-in test could not be recorded. Go back to the console and start a new test."
	samlTestPageLinkInvalid = "This sign-in test link is not valid or has expired. Go back to the console and start a new test."
)

func writeSAMLTestPage(w http.ResponseWriter, status int, text string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	_, _ = w.Write([]byte("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign-in test</title></head><body><p>" +
		text + "</p></body></html>"))
}
