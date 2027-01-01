package unit

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/jwt"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/totp"
)

func newMFAHandler(h *mfaHarness) *handler.LocalAuthHandler {
	sess := auth.NewSessionService(h.sessions, newMockAuthRefreshTokenRepo(), logger.NewNop())
	return handler.NewLocalAuthHandler(h.svc, sess, nil, defaultAuthTestConfig(), logger.NewNop())
}

func postJSON(t *testing.T, fn http.HandlerFunc, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	fn(rec, req)
	return rec
}

func hasRefreshCookie(rec *httptest.ResponseRecorder) bool {
	for _, c := range rec.Result().Cookies() {
		if strings.Contains(c.Name, "refresh") && c.Value != "" {
			return true
		}
	}
	return false
}

func TestMFAHandler_LoginReturnsChallengeWithoutSessionCookie(t *testing.T) {
	h := newMFAHarness(t)
	uid := h.seedUser(t, "hl@example.com")
	secret, _ := h.enroll(t, uid)
	h.forgetLastStep(uid)
	lh := newMFAHandler(h)

	rec := postJSON(t, lh.Login, map[string]string{"email": "hl@example.com", "password": mfaTestPassword})
	if rec.Code != http.StatusOK {
		t.Fatalf("login status %d: %s", rec.Code, rec.Body.String())
	}
	if hasRefreshCookie(rec) {
		t.Fatal("refresh cookie set before the second factor")
	}
	var ch handler.MFAChallengeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ch); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !ch.MFARequired || ch.MFAToken == "" || ch.MFAPurpose != "verify" || ch.ExpiresIn <= 0 {
		t.Fatalf("unexpected challenge response %+v", ch)
	}
	if strings.Contains(rec.Body.String(), "refresh_token") || strings.Contains(rec.Body.String(), "tenants") {
		t.Fatalf("challenge response leaks session data: %s", rec.Body.String())
	}

	// Wrong code → 401, still no cookie.
	bad := postJSON(t, lh.VerifyMFA, map[string]string{"mfa_token": ch.MFAToken, "code": wrongCode(currentCode(t, secret))})
	if bad.Code != http.StatusUnauthorized || hasRefreshCookie(bad) {
		t.Fatalf("wrong code: status %d, cookie=%v", bad.Code, hasRefreshCookie(bad))
	}

	// Right code → normal login response with the session cookie.
	code, _ := totp.Code(secret, time.Now())
	ok := postJSON(t, lh.VerifyMFA, map[string]string{"mfa_token": ch.MFAToken, "code": code})
	if ok.Code != http.StatusOK || !hasRefreshCookie(ok) {
		t.Fatalf("verify: status %d, cookie=%v body=%s", ok.Code, hasRefreshCookie(ok), ok.Body.String())
	}
	var lr handler.LoginResponse
	_ = json.Unmarshal(ok.Body.Bytes(), &lr)
	if lr.User.Email != "hl@example.com" {
		t.Fatalf("verify response user = %+v", lr.User)
	}

	// Missing code → 400.
	if rec := postJSON(t, lh.VerifyMFA, map[string]string{"mfa_token": "x"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing code: status %d", rec.Code)
	}
}

func TestMFAHandler_ForcedEnrollmentReturnsRecoveryCodesOnce(t *testing.T) {
	h := newMFAHarness(t)
	tn := newPolicyTenant(t, h.tenants, "forced-tenant", true)
	h.tenants.userMemberships = []tenant.UserMembership{{TenantID: tn.ID().String(), TenantSlug: tn.Slug(), TenantName: "Acme", Role: "member"}}
	h.seedUser(t, "fe@example.com")
	lh := newMFAHandler(h)

	rec := postJSON(t, lh.Login, map[string]string{"email": "fe@example.com", "password": mfaTestPassword})
	var ch handler.MFAChallengeResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &ch)
	if ch.MFAPurpose != "enroll" {
		t.Fatalf("purpose = %q, want enroll", ch.MFAPurpose)
	}
	start := postJSON(t, lh.StartMFAEnrollment, map[string]string{"mfa_token": ch.MFAToken})
	if start.Code != http.StatusOK || start.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("start: %d cache=%q", start.Code, start.Header().Get("Cache-Control"))
	}
	var setup handler.MFASetupResponse
	_ = json.Unmarshal(start.Body.Bytes(), &setup)
	if !strings.HasPrefix(setup.OTPAuthURI, "otpauth://totp/") || setup.Secret == "" {
		t.Fatalf("setup = %+v", setup)
	}
	code, _ := totp.Code(setup.Secret, time.Now())
	done := postJSON(t, lh.ConfirmMFAEnrollment, map[string]string{"mfa_token": ch.MFAToken, "code": code})
	if done.Code != http.StatusOK || !hasRefreshCookie(done) {
		t.Fatalf("confirm: %d %s", done.Code, done.Body.String())
	}
	var lr handler.LoginResponse
	_ = json.Unmarshal(done.Body.Bytes(), &lr)
	if len(lr.RecoveryCodes) != 10 {
		t.Fatalf("recovery codes = %d, want 10", len(lr.RecoveryCodes))
	}
}

func TestMFAHandler_MappedErrors(t *testing.T) {
	h := newMFAHarness(t)
	lh := newMFAHandler(h)
	rec := postJSON(t, lh.VerifyMFA, map[string]string{"mfa_token": "unknown", "code": "123456"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown challenge: %d", rec.Code)
	}
	if strings.Contains(strings.ToLower(rec.Body.String()), "not found") {
		t.Fatalf("error leaks internal state: %s", rec.Body.String())
	}
}

// =============================================================================
// Middleware: immediate revocation and challenge tokens
// =============================================================================

type staticRevoked map[string]bool

func (s staticRevoked) IsSessionRevoked(_ context.Context, id string) (bool, error) {
	return s[id], nil
}

func TestUnifiedAuth_RejectsRevokedSessionAndChallengeTokens(t *testing.T) {
	cfg := defaultAuthTestConfig()
	gen := jwt.NewGenerator(jwt.TokenConfig{
		Secret: cfg.JWTSecret, Issuer: cfg.JWTIssuer,
		AccessTokenDuration: cfg.AccessTokenDuration, RefreshTokenDuration: cfg.RefreshTokenDuration,
	})
	live, _, err := gen.GenerateAccessToken("11111111-1111-1111-1111-111111111111", "sess-live", "member")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	dead, _, _ := gen.GenerateAccessToken("11111111-1111-1111-1111-111111111111", "sess-dead", "member")

	mw := middleware.UnifiedAuth(middleware.UnifiedAuthConfig{
		Provider:        config.AuthProviderLocal,
		LocalValidator:  gen,
		Logger:          logger.NewNop(),
		RevokedSessions: staticRevoked{"sess-dead": true},
	})
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	call := func(token string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		mw(next).ServeHTTP(rec, req)
		return rec.Code
	}

	if got := call(live); got != http.StatusNoContent {
		t.Fatalf("live session: %d", got)
	}
	if got := call(dead); got != http.StatusUnauthorized {
		t.Fatalf("revoked session must be rejected immediately, got %d", got)
	}

	// An MFA challenge token is opaque, not a JWT: never an access token.
	h := newMFAHarness(t)
	uid := h.seedUser(t, "mw@example.com")
	h.enroll(t, uid)
	ch := h.login(t, "mw@example.com").MFAChallenge
	if got := call(ch.Token); got != http.StatusUnauthorized {
		t.Fatalf("MFA challenge accepted as bearer token: %d", got)
	}
}

func TestLocalAuthHandler_MalformedRefreshTokenIs401(t *testing.T) {
	h := newMFAHarness(t)
	lh := newMFAHandler(h)
	for _, fn := range []http.HandlerFunc{lh.ExchangeToken, lh.RefreshToken} {
		rec := postJSON(t, fn, map[string]string{"refresh_token": "not-a-jwt", "tenant_id": "00000000-0000-0000-0000-000000000001"})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("malformed refresh token: status %d, want 401 (%s)", rec.Code, rec.Body.String())
		}
	}
}

// A wrong code or password on the signed-in /users/me endpoints must be a 400:
// the UI treats any 401 as an expired session and signs the user out.
func TestMFAHandler_SelfServiceErrorsAreNot401(t *testing.T) {
	h := newMFAHarness(t)
	uid := h.seedUser(t, "self@example.com")
	lh := newMFAHandler(h)
	authed := func(fn http.HandlerFunc, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(b))
		req = req.WithContext(context.WithValue(req.Context(), middleware.UserIDKey, uid.String()))
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}

	if rec := authed(lh.SetupMFA, map[string]string{}); rec.Code != http.StatusOK {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body.String())
	}
	if rec := authed(lh.EnableMFA, map[string]string{"password": mfaTestPassword, "code": "000000"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("enable with wrong code: %d, want 400", rec.Code)
	}
	// Enabling 2FA needs the current password (settings audit A-M1).
	if rec := authed(lh.EnableMFA, map[string]string{"code": "000000"}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("enable without a password: %d, want 422", rec.Code)
	}
	if rec := authed(lh.ReplaceMFA, map[string]string{"code": "000000"}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("replace without a password: %d, want 422", rec.Code)
	}
	if u, err := h.users.GetByID(context.Background(), uid); err != nil || u.FailedLoginAttempts() != 0 {
		t.Fatalf("a missing password counted as a wrong one (%v)", err)
	}
	if rec := authed(lh.EnableMFA, map[string]string{"password": "wrong", "code": "000000"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("enable with a wrong password: %d, want 400", rec.Code)
	}
	secret, _ := h.enroll(t, uid)
	if rec := authed(lh.DisableMFA, map[string]string{"password": "wrong", "code": currentCode(t, secret)}); rec.Code != http.StatusBadRequest {
		t.Fatalf("disable with wrong password: %d, want 400", rec.Code)
	}
	if rec := authed(lh.RegenerateRecoveryCodes, map[string]string{"code": wrongCode(currentCode(t, secret))}); rec.Code != http.StatusBadRequest {
		t.Fatalf("regenerate with wrong code: %d, want 400", rec.Code)
	}
	if rec := authed(lh.ChangePassword, map[string]string{"current_password": "wrong", "new_password": "AnotherPassword1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("change password with wrong current password: %d, want 400", rec.Code)
	}
}

// Turning two-factor off while an organization requires it answers 409
// MFA_REQUIRED_BY_POLICY naming the organization; the replacement endpoints
// work for the same person and say other sessions ended.
func TestMFAHandler_TurnOffRefusedByPolicyAndReplace(t *testing.T) {
	h := newMFAHarness(t)
	tn := newPolicyTenant(t, h.tenants, "handler-2fa", true)
	h.tenants.userMemberships = []tenant.UserMembership{{TenantID: tn.ID().String(), TenantSlug: tn.Slug(), TenantName: "Acme", Role: "member"}}
	uid := h.seedUser(t, "held-handler@example.com")
	lh := newMFAHandler(h)
	authed := func(fn http.HandlerFunc, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(b))
		req = req.WithContext(context.WithValue(req.Context(), middleware.UserIDKey, uid.String()))
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}
	secret, _ := h.enroll(t, uid)
	h.forgetLastStep(uid)

	rec := authed(lh.DisableMFA, map[string]string{"password": mfaTestPassword, "code": currentCode(t, secret)})
	if rec.Code != http.StatusConflict {
		t.Fatalf("disable while required: %d %s, want 409", rec.Code, rec.Body.String())
	}
	var body struct {
		Code    string `json:"code"`
		Details struct {
			Organizations []string `json:"organizations"`
			Platform      bool     `json:"platform"`
		} `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != "MFA_REQUIRED_BY_POLICY" || len(body.Details.Organizations) != 1 || body.Details.Organizations[0] != "Acme" || body.Details.Platform {
		t.Fatalf("body = %s", rec.Body.String())
	}

	h.forgetLastStep(uid)
	rec = authed(lh.ReplaceMFA, map[string]string{"password": mfaTestPassword, "code": currentCode(t, secret)})
	if rec.Code != http.StatusOK {
		t.Fatalf("replace: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("a new secret must not be cached")
	}
	var setup struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &setup)
	rec = authed(lh.ConfirmReplaceMFA, map[string]string{"code": currentCode(t, setup.Secret)})
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body.String())
	}
	var done struct {
		RecoveryCodes      []string `json:"recovery_codes"`
		OtherSessionsEnded bool     `json:"other_sessions_ended"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &done)
	if len(done.RecoveryCodes) == 0 || !done.OtherSessionsEnded {
		t.Fatalf("confirm body = %s", rec.Body.String())
	}
	if rec := authed(lh.ConfirmReplaceMFA, map[string]string{"code": "000000"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("second confirm: %d, want 400", rec.Code)
	}
}

// The setup token of the account routes travels in a cookie only: the page
// never sees it, no other host can plant it, and it goes when the setup ends.
func TestMFAHandler_SetupTokenCookie(t *testing.T) {
	for _, secure := range []bool{true, false} {
		h := newMFAHarness(t)
		uid := h.seedUser(t, "cookie@example.com")
		cfg := defaultAuthTestConfig()
		cfg.CookieSecure = secure
		sess := auth.NewSessionService(h.sessions, newMockAuthRefreshTokenRepo(), logger.NewNop())
		lh := handler.NewLocalAuthHandler(h.svc, sess, nil, cfg, logger.NewNop())
		name := "mfa_setup"
		if secure {
			name = "__Host-mfa_setup"
		}
		call := func(fn http.HandlerFunc, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
			b, _ := json.Marshal(body)
			ctx := context.WithValue(t.Context(), middleware.UserIDKey, uid.String())
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", bytes.NewReader(b))
			for _, c := range cookies {
				req.AddCookie(c)
			}
			rec := httptest.NewRecorder()
			fn(rec, req)
			return rec
		}
		cookieOf := func(rec *httptest.ResponseRecorder) *http.Cookie {
			for _, c := range rec.Result().Cookies() {
				if c.Name == name {
					return c
				}
			}
			t.Fatalf("no %s cookie in %v", name, rec.Result().Cookies())
			return nil
		}
		secretOf := func(rec *httptest.ResponseRecorder) string {
			var s handler.MFASetupResponse
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &s) != nil || s.Secret == "" {
				t.Fatalf("setup: %d %s", rec.Code, rec.Body.String())
			}
			return s.Secret
		}

		first := call(lh.SetupMFA, map[string]string{})
		c := cookieOf(first)
		if !c.HttpOnly || c.Secure != secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || c.MaxAge != 15*60 {
			t.Fatalf("cookie = %+v", c)
		}
		if strings.Contains(first.Body.String(), c.Value) || strings.Contains(first.Body.String(), "setup_token") {
			t.Fatal("the page was given the setup token")
		}
		if got := secretOf(call(lh.SetupMFA, map[string]string{}, c)); got != secretOf(first) {
			t.Fatal("the same browser got another secret")
		}
		other := call(lh.SetupMFA, map[string]string{})
		if secretOf(other) == secretOf(first) {
			t.Fatal("another browser got the same secret")
		}
		c = cookieOf(other)
		if secure {
			// A cookie a sibling host could set, without the prefix, is ignored.
			planted := &http.Cookie{Name: "mfa_setup", Value: c.Value}
			next := call(lh.SetupMFA, map[string]string{}, planted)
			if secretOf(next) == secretOf(other) {
				t.Fatal("a cookie without the __Host- prefix was used")
			}
			c, other = cookieOf(next), next
		}

		wrong := call(lh.EnableMFA, map[string]string{"password": mfaTestPassword, "code": wrongCode(currentCode(t, secretOf(other)))}, c)
		if wrong.Code != http.StatusBadRequest || !strings.Contains(wrong.Body.String(), `"MFA_CODE_INVALID"`) {
			t.Fatalf("wrong code: %d %s", wrong.Code, wrong.Body.String())
		}
		done := call(lh.EnableMFA, map[string]string{"password": mfaTestPassword, "code": currentCode(t, secretOf(other))}, c)
		if done.Code != http.StatusOK {
			t.Fatalf("enable: %d %s", done.Code, done.Body.String())
		}
		if gone := cookieOf(done); gone.Value != "" || gone.MaxAge >= 0 {
			t.Fatalf("the cookie stays after the setup: %+v", gone)
		}

		// A replacement: the same browser again gets the same new secret.
		h.forgetLastStep(uid)
		active := secretOf(other)
		body := func() map[string]string {
			h.forgetLastStep(uid)
			return map[string]string{"password": mfaTestPassword, "code": currentCode(t, active)}
		}
		r1 := call(lh.ReplaceMFA, body(), c)
		if secretOf(r1) == active {
			t.Fatal("the active secret was shown again")
		}
		if r2 := call(lh.ReplaceMFA, body(), cookieOf(r1)); secretOf(r2) != secretOf(r1) {
			t.Fatal("starting the replacement again changed the secret")
		}
	}
}

// The sign-in start answers the token to the web server, which gives it back.
func TestMFAHandler_EnrollmentStartSetupToken(t *testing.T) {
	h := newMFAHarness(t)
	tn := newPolicyTenant(t, h.tenants, "setup-token", true)
	h.tenants.userMemberships = []tenant.UserMembership{{TenantID: tn.ID().String(), TenantSlug: tn.Slug(), TenantName: "Acme", Role: "member"}}
	h.seedUser(t, "st@example.com")
	lh := newMFAHandler(h)
	start := func(setupToken string) handler.MFAEnrollmentStartResponse {
		t.Helper()
		var ch handler.MFAChallengeResponse
		_ = json.Unmarshal(postJSON(t, lh.Login, map[string]string{"email": "st@example.com", "password": mfaTestPassword}).Body.Bytes(), &ch)
		rec := postJSON(t, lh.StartMFAEnrollment, map[string]string{"mfa_token": ch.MFAToken, "setup_token": setupToken})
		var s handler.MFAEnrollmentStartResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &s) != nil || s.Secret == "" || s.SetupToken == "" {
			t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
		}
		return s
	}
	a := start("")
	if b := start(a.SetupToken); b.Secret != a.Secret {
		t.Fatal("the same browser got another secret")
	}
	if b := start(""); b.Secret == a.Secret {
		t.Fatal("another browser got the same secret")
	}
}
