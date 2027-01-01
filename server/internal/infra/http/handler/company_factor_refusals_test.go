package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/platformuser"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The status and code a client gets for each refusal of setting up an
// authenticator from a company sign-in.
func TestCompanyFactorRefusals_StatusAndCode(t *testing.T) {
	self := (&LocalAuthHandler{logger: logger.NewNop()}).handleSelfServiceMFAError
	console := func(w http.ResponseWriter, err error) {
		(&AdminPlatformUserHandler{logger: logger.NewNop()}).writeActionError(w, err, "setup_code")
	}
	for name, c := range map[string]struct {
		write  func(http.ResponseWriter, error)
		err    error
		status int
		code   string
	}{
		"old sign-in":       {self, auth.ErrReauthRequired, http.StatusForbidden, "REAUTH_REQUIRED"},
		"setup code needed": {self, &auth.SetupCodeNeededError{Reason: auth.SetupReasonNoMail}, http.StatusConflict, "SETUP_CODE_NEEDED"},
		"wrong proof code":  {self, auth.ErrSetupCodeInvalid, http.StatusBadRequest, "SETUP_CODE_INVALID"},
		"too many codes":    {self, mfa.ErrProofCodeLimit, http.StatusTooManyRequests, "SETUP_CODE_LIMIT"},
		"counts elsewhere":  {self, auth.ErrFactorCountsElsewhere, http.StatusForbidden, "MFA_COUNTS_ELSEWHERE"},
		"not for this one":  {self, auth.ErrMFANotSupported, http.StatusBadRequest, "MFA_NOT_SUPPORTED"},
		"wrong app code":    {self, auth.ErrMFACodeInvalid, http.StatusBadRequest, "MFA_CODE_INVALID"},
		"already on":        {self, auth.ErrMFAAlreadyEnabled, http.StatusConflict, "MFA_ALREADY_ENABLED"},
		"nothing pending":   {self, auth.ErrMFANoPendingSetup, http.StatusBadRequest, "MFA_NO_PENDING_SETUP"},
		"console, not an owner without a password": {console, platformuser.ErrSetupCodeNotApplicable, http.StatusConflict, "CONFLICT"},
		"console, no such account":                 {console, shared.ErrNotFound, http.StatusNotFound, "NOT_FOUND"},
	} {
		rec := httptest.NewRecorder()
		c.write(rec, c.err)
		var body struct {
			Code    string         `json:"code"`
			Details map[string]any `json:"details"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rec.Code != c.status || body.Code != c.code {
			t.Errorf("%s: %d %s, want %d %s", name, rec.Code, body.Code, c.status, c.code)
		}
		if c.code == "SETUP_CODE_NEEDED" && body.Details["reason"] != auth.SetupReasonNoMail {
			t.Errorf("%s: details %v", name, body.Details)
		}
	}
}

// The console asks for a reason and an organization before it issues a code.
func TestCompanyFactorRefusals_ConsoleRequest(t *testing.T) {
	h := &AdminPlatformUserHandler{logger: logger.NewNop()}
	for name, body := range map[string]string{
		"no reason":       `{"tenant_id":"` + shared.NewID().String() + `"}`,
		"short reason":    `{"tenant_id":"` + shared.NewID().String() + `","reason":"short"}`,
		"no organization": `{"reason":"asked on the phone today"}`,
	} {
		rc := chi.NewRouteContext()
		rc.URLParams.Add("user_id", shared.NewID().String())
		req := httptest.NewRequestWithContext(context.WithValue(context.Background(), chi.RouteCtxKey, rc),
			http.MethodPost, "/", strings.NewReader(body))
		rec := httptest.NewRecorder()
		h.IssueSetupCode(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, rec.Code)
		}
	}
}
