package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/onboarding"
	"github.com/openctemio/openctem/server/internal/app/orgdeletion"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/apierror"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/password"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// LocalAuthHandler handles local authentication requests.
type LocalAuthHandler struct {
	authService *auth.AuthService
	// deletions: an owner cancels a scheduled organization deletion.
	deletions *orgdeletion.Service
	// onboarding serves the fork of an account without an organization.
	onboarding     *onboarding.Service
	sessionService *auth.SessionService
	emailService   *auth.EmailService
	authConfig     config.AuthConfig
	cookieConfig   CookieConfig
	csrfConfig     middleware.CSRFConfig
	validator      *validator.Validator
	logger         *logger.Logger
	// signupPolicy answers registration_enabled on /auth/info (the console
	// sign-up setting). Nil: SIGNUP_MODE=open from the config.
	signupPolicy signupdom.PolicySource
	// captcha, when set (CAPTCHA_TURNSTILE_SECRET), must pass before a
	// registration is looked at, and before a sign-in after repeated
	// failures from the same address.
	captcha Captcha
	// loginFailures counts failed sign-ins per client address.
	loginFailures LoginFailureCounter
}

// Captcha verifies a CAPTCHA token from the browser (Cloudflare Turnstile).
type Captcha interface {
	Verify(ctx context.Context, token, remoteIP string) (bool, error)
}

// SetCaptcha requires a passing CAPTCHA on registration.
func (h *LocalAuthHandler) SetCaptcha(c Captcha) { h.captcha = c }

// CodeCaptchaFailed is the error code of a missing or failed CAPTCHA.
const CodeCaptchaFailed apierror.Code = "CAPTCHA_FAILED"

// SetSignupPolicy wires the platform sign-up policy.
func (h *LocalAuthHandler) SetSignupPolicy(p signupdom.PolicySource) { h.signupPolicy = p }

// registrationEnabled reports whether some public account sign-up is open
// (accounts domain or open in the policy in force).
func (h *LocalAuthHandler) registrationEnabled(r *http.Request) bool {
	if h.signupPolicy != nil {
		return h.signupPolicy.Current(r.Context()).AllowsPublicSignup()
	}
	return h.authConfig.SignupOpen()
}

// CodeSignupNotAvailable is the error code of every sign-up refusal; the web
// shows the "not set up" page for it.
const CodeSignupNotAvailable apierror.Code = "SIGNUP_NOT_AVAILABLE"

// writeSignupNotAvailable is the one answer of every refused sign-up path
// (register, social sign-in): the same status, code and text whatever the
// reason, so it says nothing about the email or the organization.
func writeSignupNotAvailable(w http.ResponseWriter) {
	apierror.New(http.StatusForbidden, CodeSignupNotAvailable,
		"Your organization isn't set up yet. Ask your administrator to invite you.").WriteJSON(w)
}

// CodeSignupSSORequired is the error code of a sign-up refused because the
// address's domain requires its organization's SSO. The answer names no
// organization; the web sends the person through email-first discovery.
const CodeSignupSSORequired apierror.Code = "SSO_REQUIRED"

// NewLocalAuthHandler creates a new LocalAuthHandler.
func NewLocalAuthHandler(
	authService *auth.AuthService,
	sessionService *auth.SessionService,
	emailService *auth.EmailService,
	authConfig config.AuthConfig,
	log *logger.Logger,
) *LocalAuthHandler {
	return &LocalAuthHandler{
		authService:    authService,
		sessionService: sessionService,
		emailService:   emailService,
		authConfig:     authConfig,
		cookieConfig:   NewCookieConfig(authConfig),
		csrfConfig:     middleware.NewCSRFConfig(authConfig, log),
		validator:      validator.New(),
		logger:         log.With("handler", "local_auth"),
	}
}

// RegisterRequest is the request body for user registration.
type RegisterRequest struct {
	Email    string `json:"email" validate:"required,email,max=255"`
	Password string `json:"password" validate:"required,min=8,max=128"`
	Name     string `json:"name" validate:"required,max=255"`
	// InvitationToken is optional: when present, the register flow
	// resolves the target tenant from the invitation and uses that
	// tenant's email-verification rule. Without this, registrations via
	// invitation links would fall back to the platform default and
	// silently ignore an admin's per-tenant "never" setting.
	InvitationToken string `json:"invitation_token,omitempty" validate:"omitempty,max=200"`
	// CaptchaToken is the Turnstile token when a CAPTCHA is configured.
	CaptchaToken string `json:"captcha_token,omitempty" validate:"omitempty,max=2048"`
}

// RegisterResponse is the response body for user registration.
type RegisterResponse struct {
	ID                   string `json:"id"`
	Email                string `json:"email"`
	Name                 string `json:"name"`
	RequiresVerification bool   `json:"requires_verification"`
	Message              string `json:"message"`
}

// Register handles user registration.
// @Summary      Register user
// @Description  Registers a new user with email and password
// @Tags         Authentication
// @Accept       json
// @Produce      json
// @Param        request  body      RegisterRequest  true  "Registration data"
// @Success      201  {object}  RegisterResponse
// @Failure      400  {object}  map[string]string
// @Failure      409  {object}  map[string]string
// @Router       /auth/register [post]
func (h *LocalAuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		apierror.ValidationFailed("Validation failed", err).WriteJSON(w)
		return
	}

	// The CAPTCHA is checked before the account lookup and the same way for
	// every address, so it says nothing about the email. A verifier error
	// (Turnstile unreachable) refuses: sign-up is not worth an open door.
	if captchaOn(r.Context(), h.captcha) {
		ok, cerr := h.captcha.Verify(r.Context(), req.CaptchaToken, getClientIP(r))
		if cerr != nil || !ok {
			if cerr != nil {
				h.logger.Warn("captcha verification failed", "error", logger.SanitizeError(cerr))
			}
			apierror.New(http.StatusBadRequest, CodeCaptchaFailed, "Complete the check and try again.").WriteJSON(w)
			return
		}
	}

	result, err := h.authService.Register(r.Context(), auth.RegisterInput{
		Email:           req.Email,
		Password:        req.Password,
		Name:            req.Name,
		InvitationToken: req.InvitationToken,
	})
	if err != nil {
		h.handleAuthError(w, err)
		return
	}

	// SECURITY (anti-enumeration): a new and an already registered email get
	// byte-identical responses. The body never carries the account id, echoes
	// the submitted email and name (normalized the same way), and states the
	// verification rule that applies to a new account either way. The
	// verification email is sent after the response, so its latency does not
	// tell the two apart either.
	resp := RegisterResponse{
		Email:                strings.TrimSpace(strings.ToLower(req.Email)),
		Name:                 strings.TrimSpace(req.Name),
		RequiresVerification: result.RequiresVerification,
		Message:              registerMessage(result.RequiresVerification),
	}

	// Registering again with an address whose account never verified emails
	// a set-password link instead of a new verification link: following it
	// verifies the address AND replaces the password, so an account someone
	// else registered first with this address cannot be kept by them. This is
	// the way back for a user whose verification email was lost or expired.
	if result.EmailExisted && result.ExistingUnverified {
		h.sendResetLinkAsync(r, req.Email)
	}

	if !result.EmailExisted && result.User != nil && result.RequiresVerification &&
		result.VerificationToken != "" && h.emailService != nil {
		u := result.User
		token := result.VerificationToken
		duration := h.authConfig.EmailVerificationDuration
		safego.Go(h.logger, "auth:verification-email", func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
			defer cancel()
			if err := h.emailService.SendVerificationEmail(ctx, u.Email(), u.Name(), token, duration); err != nil {
				// The user can request another email.
				h.logger.Error("failed to send verification email",
					"email", logger.SanitizeValue(u.Email()),
					"error", logger.SanitizeError(err),
				)
			}
		})
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

// registerMessage is the one message a registration answers with, whether or
// not the email already had an account.
func registerMessage(requiresVerification bool) string {
	if requiresVerification {
		return "Registration received. Please check your email to verify your account."
	}
	return "Registration received. You can now sign in."
}

// LoginRequest is the request body for login.
type LoginRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required"`
	// CaptchaToken is required after repeated failed sign-ins from the same
	// address (403 CAPTCHA_REQUIRED otherwise).
	CaptchaToken string `json:"captcha_token,omitempty"`
}

// TenantInfo represents tenant membership info in login response.
type TenantInfo struct {
	ID   string      `json:"id"`
	Slug string      `json:"slug"`
	Name string      `json:"name"`
	Role rolekey.Key `json:"role" swaggertype:"string"`
	// OrganizationSuspended (suspended_tenants only): the organization is
	// suspended by a platform administrator, not the membership.
	OrganizationSuspended bool `json:"organization_suspended,omitempty"`
	// DeletionDueAt (suspended_tenants only): an owner scheduled the
	// organization's deletion for this time; an owner can still cancel.
	DeletionDueAt *time.Time `json:"deletion_due_at,omitempty"`
}

// LoginResponse is the response body for login.
// Returns a global refresh token and list of tenants.
// Client must call POST /api/v1/auth/token to get tenant-scoped access token.
// Note: refresh_token is also set as httpOnly cookie for security (XSS protection).
type LoginResponse struct {
	RefreshToken string       `json:"refresh_token,omitempty"` // Also set in httpOnly cookie
	TokenType    string       `json:"token_type"`
	ExpiresIn    int64        `json:"expires_in"`
	User         UserInfo     `json:"user"`
	Tenants      []TenantInfo `json:"tenants"`
	// SuspendedTenants is non-empty when the user has memberships that
	// are currently suspended. The client uses this to show a clear
	// "your access to X is suspended" notice instead of bouncing the
	// user to /onboarding/create-team. Suspended tenants are NOT
	// accessible — the user cannot pick one and exchange a token.
	SuspendedTenants []TenantInfo `json:"suspended_tenants,omitempty"`
	// RecoveryCodes is present only on the response that completes a forced
	// 2FA enrollment (POST /auth/mfa/enroll/confirm). Shown once.
	RecoveryCodes []string `json:"recovery_codes,omitempty"`
}

// UserInfo contains basic user information.
type UserInfo struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
	// Theme and Language are the account's saved preferences, so the console
	// applies them on every browser right at sign-in (empty: not set).
	Theme    string `json:"theme,omitempty"`
	Language string `json:"language,omitempty"`
}

// signedInUserInfo is the user block of a completed sign-in: who signed in
// and their own saved theme and language. Only the signed-in person reads it.
func signedInUserInfo(u *userdom.User) UserInfo {
	p := u.Preferences()
	return UserInfo{ID: u.ID().String(), Email: u.Email(), Name: u.Name(), Theme: p.Theme, Language: p.Language}
}

// Login handles user login.
// @Summary      User login
// @Description  Authenticates a user and returns refresh token and tenant list
// @Tags         Authentication
// @Accept       json
// @Produce      json
// @Param        request  body      LoginRequest  true  "Login credentials"
// @Success      200  {object}  LoginResponse
// @Failure      400  {object}  map[string]string
// @Failure      401  {object}  map[string]string
// @Failure      403  {object}  map[string]string
// @Router       /auth/login [post]
func (h *LocalAuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		apierror.ValidationFailed("Validation failed", err).WriteJSON(w)
		return
	}

	// Get client info
	ipAddress := getClientIP(r)
	userAgent := r.UserAgent()

	// Failed sign-ins are counted per network; the CAPTCHA answer is checked
	// against the address itself.
	network := httpsec.NetworkKey(ipAddress)
	if h.loginNeedsCaptcha(r, network) {
		ok, cerr := h.captcha.Verify(r.Context(), strings.TrimSpace(req.CaptchaToken), ipAddress)
		if cerr != nil || !ok {
			apierror.New(http.StatusForbidden, CodeCaptchaRequired,
				"Complete the security check and try again.").WriteJSON(w)
			return
		}
	}

	result, err := h.authService.Login(r.Context(), auth.LoginInput{
		Email:       req.Email,
		Password:    req.Password,
		IPAddress:   ipAddress,
		UserAgent:   userAgent,
		DeviceToken: h.deviceToken(r),
	})
	if err != nil {
		if h.loginFailures != nil && errors.Is(err, auth.ErrInvalidCredentials) {
			if rerr := h.loginFailures.Record(r.Context(), network); rerr != nil {
				h.logger.Warn("record failed sign-in", "error", rerr)
			}
		}
		h.handleAuthError(w, err)
		return
	}
	// A success does not clear the address's count: one sprayer signing in
	// to their own account between attempts must not escape the CAPTCHA.
	// The count decays with LoginFailureWindow; the account's own failure
	// state (lockout) is reset by the sign-in itself.

	// Password was right but a second factor is needed: answer with the
	// challenge only. No cookie is set and no session exists yet.
	if result.MFAChallenge != nil {
		writeMFAChallenge(w, result.MFAChallenge)
		return
	}

	h.writeLoginSuccess(w, r, result, nil)
}

// writeLoginSuccess sets the session cookies and writes the login response
// shared by password login and the second-factor steps. recoveryCodes is set
// only when the login just completed a forced 2FA enrollment.
func (h *LocalAuthHandler) writeLoginSuccess(w http.ResponseWriter, r *http.Request, result *auth.LoginResult, recoveryCodes []string) {
	// Convert tenant memberships to response format
	tenants := make([]TenantInfo, len(result.Tenants))
	for i, t := range result.Tenants {
		tenants[i] = TenantInfo{
			ID:   t.TenantID,
			Slug: t.TenantSlug,
			Name: t.TenantName,
			Role: rolekey.Key(t.Role),
		}
	}

	// Convert suspended memberships (may be nil — that's fine, omitempty
	// keeps the response clean for the typical case).
	var suspendedTenants []TenantInfo
	if len(result.SuspendedTenants) > 0 {
		suspendedTenants = make([]TenantInfo, len(result.SuspendedTenants))
		for i, t := range result.SuspendedTenants {
			suspendedTenants[i] = TenantInfo{
				ID:                    t.TenantID,
				Slug:                  t.TenantSlug,
				Name:                  t.TenantName,
				Role:                  rolekey.Key(t.Role),
				OrganizationSuspended: t.OrganizationSuspended,
				DeletionDueAt:         t.DeletionDueAt,
			}
		}
	}

	// Calculate expires_in in seconds (for refresh token)
	expiresIn := int64(h.authConfig.RefreshTokenDuration.Seconds())

	// Set refresh token as httpOnly cookie (XSS protection)
	setSignInDeviceCookie(w, signInDeviceCookie, result.DeviceToken, h.cookieConfig.Secure)
	SetRefreshTokenCookie(w, result.RefreshToken, result.ExpiresAt, h.cookieConfig)

	// Generate and set CSRF token (readable by JavaScript for double-submit pattern)
	csrfToken, err := middleware.GenerateCSRFToken()
	if err != nil {
		h.logger.Error("failed to generate CSRF token", "error", err)
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	middleware.SetCSRFTokenCookie(w, csrfToken, h.csrfConfig)

	// SECURITY (S-3): Do NOT include refresh_token in the response body.
	// It is set as an httpOnly cookie above (SetRefreshTokenCookie) which is
	// the only place a browser-bound client should read it from. Returning
	// it in the body lets any XSS / browser extension / analytics middleware
	// capture the long-lived credential, enabling persistent ATO.
	resp := LoginResponse{
		TokenType: "Bearer",
		ExpiresIn: expiresIn,
		User: UserInfo{
			ID:       result.User.ID().String(),
			Email:    result.User.Email(),
			Name:     result.User.Name(),
			Theme:    result.User.Preferences().Theme,
			Language: result.User.Preferences().Language,
		},
		Tenants:          tenants,
		SuspendedTenants: suspendedTenants,
		RecoveryCodes:    recoveryCodes,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

// Logout handles user logout.
// @Summary      User logout
// @Description  Logs out the current user and invalidates the session
// @Tags         Authentication
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  map[string]string
// @Failure      400  {object}  map[string]string
// @Failure      503  {object}  map[string]string
// @Router       /auth/logout [post]
func (h *LocalAuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	sessionID := middleware.GetSessionID(r.Context())
	if sessionID == "" {
		// Try to get from local claims
		if claims := middleware.GetLocalClaims(r.Context()); claims != nil {
			sessionID = claims.SessionID
		}
	}

	if sessionID == "" {
		apierror.BadRequest("Session ID not found").WriteJSON(w)
		return
	}

	h.finishLogout(w, h.authService.Logout(r.Context(), sessionID))
}

// logoutRequest is the optional body of POST /auth/logout.
type logoutRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// LogoutWithRefreshToken signs out by the refresh token when the request
// carries one (in the body, or in the refresh_token cookie with the CSRF
// pair) and hands every other request to withAccessToken, the access-token
// sign-out. The refresh token outlives the access token, so this is the path
// that still ends the server-side session after the access token expired.
func (h *LocalAuthHandler) LogoutWithRefreshToken(withAccessToken http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req logoutRequest
		if r.Body != nil {
			// An empty or non-JSON body is a plain access-token sign-out.
			_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
		}
		token, ok := h.refreshTokenFrom(w, r, req.RefreshToken)
		if !ok {
			return
		}
		if token == "" {
			withAccessToken.ServeHTTP(w, r)
			return
		}
		h.finishLogout(w, h.authService.LogoutByRefreshToken(r.Context(), token))
	}
}

// finishLogout answers a sign-out. Signing out twice is fine: a session that
// is over already counts as signed out. When the session could not be ended
// the answer is 503 and the cookies stay, so nobody is told that they are
// signed out while the session still works.
func (h *LocalAuthHandler) finishLogout(w http.ResponseWriter, err error) {
	if err != nil && !errors.Is(err, sessiondom.ErrSessionRevoked) {
		h.logger.Error("logout failed", "error", err)
		apierror.ServiceUnavailable("The session was not ended. Try again.").WriteJSON(w)
		return
	}
	h.writeLoggedOut(w)
}

// writeLoggedOut clears the session cookies and answers the sign-out.
func (h *LocalAuthHandler) writeLoggedOut(w http.ResponseWriter) {
	ClearRefreshTokenCookie(w, h.cookieConfig)
	ClearTenantCookie(w, h.cookieConfig)
	middleware.ClearCSRFTokenCookie(w, h.csrfConfig)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "Logged out successfully",
	})
}

// refreshTokenFrom returns the refresh token that authenticates a
// refresh-token route (/auth/token, /auth/refresh, /auth/create-first-team,
// /invitations/accept-with-refresh). A token sent in the body is a
// deliberate, non-ambient credential (server-to-server callers such as the
// UI's Next routes use it) and needs nothing else. A token taken from the
// refresh_token cookie is ambient - the browser attaches it to any request -
// so it is accepted only with the double-submit CSRF pair (csrf_token cookie
// + X-CSRF-Token header), like every other cookie-authenticated write. On a
// failed check it writes the 403 and returns ok=false. An empty token with
// ok=true means the request carried none.
// RefreshClientBindingHeader carries the browser's refresh client binding:
// a random secret the web server keeps per browser in its own HttpOnly cookie
// and forwards on /auth/refresh and /auth/token. The rotation grace requires
// it (auth.refreshClientFingerprint), so a copied refresh token is not enough
// to collect a successor inside the grace.
const RefreshClientBindingHeader = "X-Refresh-Client-Binding"

// refreshClientBinding returns the client binding header when it is a
// well-formed binding (32 to 128 characters of [A-Za-z0-9_-]), else "" (no
// grace). Anything else is ignored rather than refused: the binding only
// widens what a client may do, it never authenticates on its own.
func refreshClientBinding(r *http.Request) string {
	v := r.Header.Get(RefreshClientBindingHeader)
	if len(v) < 32 || len(v) > 128 {
		return ""
	}
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return ""
		}
	}
	return v
}

func (h *LocalAuthHandler) refreshTokenFrom(w http.ResponseWriter, r *http.Request, bodyToken string) (string, bool) {
	if bodyToken != "" {
		return bodyToken, true
	}
	cookieToken := GetRefreshTokenFromCookie(r, h.cookieConfig)
	if cookieToken == "" {
		return "", true
	}
	if !middleware.CheckDoubleSubmit(w, r, h.logger) {
		return "", false
	}
	return cookieToken, true
}

// ExchangeTokenRequest is the request body for token exchange.
// refresh_token can be omitted if sent via httpOnly cookie.
type ExchangeTokenRequest struct {
	RefreshToken string `json:"refresh_token"` // Optional if cookie is present
	TenantID     string `json:"tenant_id" validate:"required"`
}

// ExchangeTokenResponse is the response body for token exchange.
type ExchangeTokenResponse struct {
	AccessToken string      `json:"access_token"`
	TokenType   string      `json:"token_type"`
	ExpiresIn   int64       `json:"expires_in"`
	TenantID    string      `json:"tenant_id"`
	TenantSlug  string      `json:"tenant_slug"`
	Role        rolekey.Key `json:"role" swaggertype:"string"`
}

// ExchangeToken exchanges a global refresh token for a tenant-scoped access token.
// @Summary      Exchange token
// @Description  Exchanges refresh token for tenant-scoped access token
// @Tags         Authentication
// @Accept       json
// @Produce      json
// @Param        request  body      ExchangeTokenRequest  true  "Token exchange data"
// @Success      200  {object}  ExchangeTokenResponse
// @Failure      400  {object}  map[string]string
// @Failure      401  {object}  map[string]string
// @Router       /auth/token [post]
func (h *LocalAuthHandler) ExchangeToken(w http.ResponseWriter, r *http.Request) {
	var req ExchangeTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		apierror.ValidationFailed("Validation failed", err).WriteJSON(w)
		return
	}

	refreshToken, ok := h.refreshTokenFrom(w, r, req.RefreshToken)
	if !ok {
		return
	}
	if refreshToken == "" {
		apierror.BadRequest("refresh_token is required (in body or cookie)").WriteJSON(w)
		return
	}

	result, err := h.authService.ExchangeToken(r.Context(), auth.ExchangeTokenInput{
		RefreshToken:  refreshToken,
		TenantID:      req.TenantID,
		UserAgent:     r.UserAgent(),
		ClientBinding: refreshClientBinding(r),
	})
	if err != nil {
		h.handleAuthError(w, err)
		return
	}

	expiresIn := int64(h.authConfig.AccessTokenDuration.Seconds())

	// S-3-rotate: ExchangeToken now rotates the refresh token. Persist the
	// NEW refresh token to the httpOnly cookie so the next call works.
	// Body intentionally OMITS the refresh token — it lives in cookie only
	// (matches S-3 hardening: never echo refresh tokens in JSON bodies).
	if result.RefreshToken != "" {
		refreshExpiresAt := time.Now().Add(h.authConfig.RefreshTokenDuration)
		SetRefreshTokenCookie(w, result.RefreshToken, refreshExpiresAt, h.cookieConfig)
	}

	resp := ExchangeTokenResponse{
		AccessToken: result.AccessToken,
		TokenType:   "Bearer",
		ExpiresIn:   expiresIn,
		TenantID:    result.TenantID,
		TenantSlug:  result.TenantSlug,
		Role:        rolekey.Key(result.Role),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

// RefreshTokenRequest is the request body for token refresh.
// refresh_token can be omitted if sent via httpOnly cookie.
type RefreshTokenRequest struct {
	RefreshToken string `json:"refresh_token"` // Optional if cookie is present
	TenantID     string `json:"tenant_id" validate:"required"`
}

// RefreshTokenResponse is the response body for token refresh.
// Returns both new access token and rotated refresh token.
// Note: new refresh_token is also set in httpOnly cookie.
type RefreshTokenResponse struct {
	AccessToken  string      `json:"access_token"`
	RefreshToken string      `json:"refresh_token,omitempty"` // Also set in httpOnly cookie
	TokenType    string      `json:"token_type"`
	ExpiresIn    int64       `json:"expires_in"`
	TenantID     string      `json:"tenant_id"`
	TenantSlug   string      `json:"tenant_slug"`
	Role         rolekey.Key `json:"role" swaggertype:"string"`
}

// RefreshToken handles token refresh with rotation.
// @Summary      Refresh token
// @Description  Refreshes access token and rotates refresh token
// @Tags         Authentication
// @Accept       json
// @Produce      json
// @Param        request  body      RefreshTokenRequest  true  "Refresh token data"
// @Success      200  {object}  RefreshTokenResponse
// @Failure      400  {object}  map[string]string
// @Failure      401  {object}  map[string]string
// @Router       /auth/refresh [post]
func (h *LocalAuthHandler) RefreshToken(w http.ResponseWriter, r *http.Request) {
	var req RefreshTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		apierror.ValidationFailed("Validation failed", err).WriteJSON(w)
		return
	}

	refreshToken, ok := h.refreshTokenFrom(w, r, req.RefreshToken)
	if !ok {
		return
	}
	if refreshToken == "" {
		apierror.BadRequest("refresh_token is required (in body or cookie)").WriteJSON(w)
		return
	}

	ipAddress := getClientIP(r)
	userAgent := r.UserAgent()

	result, err := h.authService.RefreshToken(r.Context(), auth.RefreshTokenInput{
		RefreshToken:  refreshToken,
		TenantID:      req.TenantID,
		IPAddress:     ipAddress,
		UserAgent:     userAgent,
		ClientBinding: refreshClientBinding(r),
	})
	if err != nil {
		h.handleAuthError(w, err)
		return
	}

	expiresIn := int64(h.authConfig.AccessTokenDuration.Seconds())

	// Set rotated refresh token in httpOnly cookie
	refreshExpiresAt := result.RefreshExpiresAt
	SetRefreshTokenCookie(w, result.RefreshToken, refreshExpiresAt, h.cookieConfig)

	// Rotate CSRF token as well for additional security
	csrfToken, err := middleware.GenerateCSRFToken()
	if err != nil {
		h.logger.Error("failed to generate CSRF token", "error", err)
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	middleware.SetCSRFTokenCookie(w, csrfToken, h.csrfConfig)

	// SECURITY (S-3): omit refresh_token from response body — set in httpOnly
	// cookie above. Browser clients never need it in JS.
	resp := RefreshTokenResponse{
		AccessToken: result.AccessToken,
		TokenType:   "Bearer",
		ExpiresIn:   expiresIn,
		TenantID:    result.TenantID,
		TenantSlug:  result.TenantSlug,
		Role:        rolekey.Key(result.Role),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

// CreateFirstTeamRequest is the request body for creating first team.
type CreateFirstTeamRequest struct {
	TeamName string `json:"team_name" validate:"required,min=2,max=100"`
	TeamSlug string `json:"team_slug" validate:"required,min=3,max=50"`
	// ModulePresetID is the starting set picked on the form (for example
	// "vm_essentials" or "minimal"); empty keeps every module on. An unknown
	// id is refused before anything is created.
	ModulePresetID string `json:"module_preset_id,omitempty" validate:"omitempty,max=64"`
	// RefreshToken authenticates the call when sent server-to-server; a
	// browser uses the refresh_token cookie plus the CSRF pair instead.
	RefreshToken string `json:"refresh_token,omitempty"`
}

// CreateFirstTeamResponse is the response body for creating first team.
type CreateFirstTeamResponse struct {
	AccessToken  string      `json:"access_token"`
	RefreshToken string      `json:"refresh_token"`
	TokenType    string      `json:"token_type"`
	ExpiresIn    int64       `json:"expires_in"`
	TenantID     string      `json:"tenant_id"`
	TenantSlug   string      `json:"tenant_slug"`
	TenantName   string      `json:"tenant_name"`
	Role         rolekey.Key `json:"role" swaggertype:"string"`
	// MFARequired: the organization was created but requires two-factor
	// authentication from its owner. access_token is empty; the rotated
	// refresh token keeps the session, and the owner sets the factor up in
	// place (POST /auth/mfa/enroll/session) before opening the organization.
	MFARequired bool `json:"mfa_required,omitempty"`
}

// CreateFirstTeam handles creating the first team for a new user.
// POST /api/v1/auth/create-first-team
// This endpoint uses refresh_token for authentication since user has no access_token yet.
// The refresh token can be provided in the request body OR via httpOnly cookie.
func (h *LocalAuthHandler) CreateFirstTeam(w http.ResponseWriter, r *http.Request) {
	var req CreateFirstTeamRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		apierror.ValidationFailed("Validation failed", err).WriteJSON(w)
		return
	}

	if req.ModulePresetID != "" && moduledom.FindPreset(req.ModulePresetID) == nil {
		apierror.BadRequest("Unknown starting set").WriteJSON(w)
		return
	}

	refreshToken, ok := h.refreshTokenFrom(w, r, req.RefreshToken)
	if !ok {
		return
	}
	if refreshToken == "" {
		apierror.Unauthorized("refresh_token is required (in body or cookie)").WriteJSON(w)
		return
	}

	result, err := h.authService.CreateFirstTeam(r.Context(), auth.CreateFirstTeamInput{
		RefreshToken:   refreshToken,
		TeamName:       req.TeamName,
		TeamSlug:       req.TeamSlug,
		ModulePresetID: req.ModulePresetID,
		IPAddress:      getClientIP(r),
		UserAgent:      r.UserAgent(),
	})
	if err != nil {
		h.handleAuthError(w, err)
		return
	}

	expiresIn := int64(h.authConfig.AccessTokenDuration.Seconds())
	refreshExpiresAt := result.ExpiresAt.Add(h.authConfig.RefreshTokenDuration)
	if result.MFARequired {
		// No access token was minted: the refresh token lives from now.
		expiresIn = 0
		refreshExpiresAt = time.Now().Add(h.authConfig.RefreshTokenDuration)
	}

	// Set new refresh token in httpOnly cookie
	SetRefreshTokenCookie(w, result.RefreshToken, refreshExpiresAt, h.cookieConfig)

	// Set tenant cookie so frontend knows user now has a tenant (JSON format with id, slug, role)
	SetTenantCookie(w, result.Tenant.TenantID, result.Tenant.TenantSlug, result.Tenant.Role, h.cookieConfig)

	// Generate CSRF token
	csrfToken, err := middleware.GenerateCSRFToken()
	if err != nil {
		h.logger.Error("failed to generate CSRF token", "error", err)
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	middleware.SetCSRFTokenCookie(w, csrfToken, h.csrfConfig)

	resp := CreateFirstTeamResponse{
		AccessToken:  result.AccessToken,
		RefreshToken: result.RefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    expiresIn,
		TenantID:     result.Tenant.TenantID,
		TenantSlug:   result.Tenant.TenantSlug,
		TenantName:   result.Tenant.TenantName,
		Role:         rolekey.Key(result.Tenant.Role),
		MFARequired:  result.MFARequired,
	}

	h.logger.Info("first team created via API",
		"tenant_id", result.Tenant.TenantID,
		"tenant_name", result.Tenant.TenantName,
	)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(resp)
}

// AcceptInvitationWithRefreshResponse is the response body for accepting invitation with refresh token.
type AcceptInvitationWithRefreshResponse struct {
	AccessToken  string      `json:"access_token"`
	RefreshToken string      `json:"refresh_token"`
	TokenType    string      `json:"token_type"`
	ExpiresIn    int64       `json:"expires_in"`
	TenantID     string      `json:"tenant_id"`
	TenantSlug   string      `json:"tenant_slug"`
	TenantName   string      `json:"tenant_name"`
	Role         rolekey.Key `json:"role" swaggertype:"string"`
}

// AcceptInvitationWithRefreshRequest is the body of
// POST /api/v1/invitations/accept-with-refresh. refresh_token may be omitted
// when the browser sends the refresh_token cookie (with the CSRF pair).
type AcceptInvitationWithRefreshRequest struct {
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

// AcceptInvitationWithRefreshBody handles
// POST /api/v1/invitations/accept-with-refresh: accept an invitation with a
// refresh token, for an invited user who has no organization yet (so no
// tenant-scoped access token). The invitation token travels in the body.
// @Summary      Accept an invitation with a refresh token
// @Description  For an invited user without an organization yet: accepts the invitation and issues an access token for the new organization. The refresh token comes from the body or the httpOnly cookie (cookie requires the CSRF pair). The invitation token travels in the body, never in the URL.
// @Tags         Invitations
// @Accept       json
// @Produce      json
// @Param        request  body      AcceptInvitationWithRefreshRequest  true  "Invitation token and optional refresh token"
// @Success      200  {object}  AcceptInvitationWithRefreshResponse
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /invitations/accept-with-refresh [post]
func (h *LocalAuthHandler) AcceptInvitationWithRefreshBody(w http.ResponseWriter, r *http.Request) {
	var body AcceptInvitationWithRefreshRequest
	if !decodeInvitationBody(w, r, &body) {
		return
	}
	if !validInvitationToken(body.Token) {
		apierror.BadRequest("Invalid invitation token").WriteJSON(w)
		return
	}
	h.acceptInvitationWithRefresh(w, r, body.Token, body.RefreshToken)
}

// AcceptInvitationWithRefresh handles
// POST /api/v1/invitations/{token}/accept-with-refresh (deprecated; the
// successor is POST /api/v1/invitations/accept-with-refresh).
// The refresh token is obtained from the body or the httpOnly cookie.
func (h *LocalAuthHandler) AcceptInvitationWithRefresh(w http.ResponseWriter, r *http.Request) {
	invitationToken, ok := invitationTokenFromPath(w, r)
	if !ok {
		return
	}

	// Optional body: {"refresh_token": "..."} for server-to-server callers.
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	}
	h.acceptInvitationWithRefresh(w, r, invitationToken, body.RefreshToken)
}

// SessionMFAChallengeRequest is the body of POST /api/v1/auth/mfa/enroll/session.
// refresh_token may be omitted when the browser sends the refresh_token cookie
// (with the CSRF pair).
type SessionMFAChallengeRequest struct {
	RefreshToken string `json:"refresh_token,omitempty"`
}

// SessionMFAChallenge handles POST /api/v1/auth/mfa/enroll/session: a signed-in
// session that an organization's 2FA policy holds back (accept-with-refresh,
// token exchange or refresh answered 403 MFA_ENROLLMENT_REQUIRED) asks for the
// challenge that /auth/mfa/enroll/start|confirm or /auth/mfa/verify complete in
// place. The completion signs the person in again with a session that proved
// the factor.
// @Summary      Start the second-factor step for a signed-in session
// @Description  For a session refused with MFA_ENROLLMENT_REQUIRED: issues an enrollment challenge (no factor yet) or a verify challenge (factor enabled), with the names of the organizations that require it. Authenticated by the refresh token (body or cookie with the CSRF pair); the refresh token is not spent. Enrollment challenges need a session signed in within the last 15 minutes (else 403 REAUTH_REQUIRED: sign in again with the password); verify challenges have no such limit. A session started through an organization's identity provider gets a verify challenge when the account has its own factor, else 400 MFA_FEDERATED_SESSION (sign in with the password to set it up) or MFA_NO_OWN_SIGN_IN (the account has no password); the session it opens stays one of that provider. A session started with a social provider (Google, GitHub, Microsoft) may enroll.
// @Tags         Authentication
// @Accept       json
// @Produce      json
// @Param        request  body      SessionMFAChallengeRequest  false  "Optional refresh token"
// @Success      200  {object}  MFAChallengeResponse
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /auth/mfa/enroll/session [post]
func (h *LocalAuthHandler) SessionMFAChallenge(w http.ResponseWriter, r *http.Request) {
	var body SessionMFAChallengeRequest
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	}
	refreshToken, ok := h.refreshTokenFrom(w, r, body.RefreshToken)
	if !ok {
		return
	}
	if refreshToken == "" {
		apierror.Unauthorized("refresh_token is required (in body or cookie)").WriteJSON(w)
		return
	}
	info, err := h.authService.SessionMFAChallenge(r.Context(), refreshToken, getClientIP(r), r.UserAgent())
	if err != nil {
		h.handleAuthError(w, err)
		return
	}
	writeMFAChallenge(w, info)
}

func (h *LocalAuthHandler) acceptInvitationWithRefresh(w http.ResponseWriter, r *http.Request, invitationToken, bodyRefreshToken string) {
	refreshToken, ok := h.refreshTokenFrom(w, r, bodyRefreshToken)
	if !ok {
		return
	}
	if refreshToken == "" {
		apierror.Unauthorized("refresh_token is required (in body or cookie)").WriteJSON(w)
		return
	}

	result, err := h.authService.AcceptInvitationWithRefreshToken(r.Context(), auth.AcceptInvitationWithRefreshTokenInput{
		RefreshToken:    refreshToken,
		InvitationToken: invitationToken,
	})
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			apierror.NotFound("Invitation").WriteJSON(w)
			return
		}
		h.handleAuthError(w, err)
		return
	}

	expiresIn := int64(h.authConfig.AccessTokenDuration.Seconds())

	// Set access token in httpOnly cookie (so browser has it for subsequent requests)
	SetAccessTokenCookie(w, result.AccessToken, result.ExpiresAt, h.cookieConfig)

	// Set new refresh token in httpOnly cookie
	refreshExpiresAt := result.ExpiresAt.Add(h.authConfig.RefreshTokenDuration)
	SetRefreshTokenCookie(w, result.RefreshToken, refreshExpiresAt, h.cookieConfig)

	// Set tenant cookie so frontend knows user now has a tenant (JSON format with id, slug, role)
	SetTenantCookie(w, result.Tenant.TenantID, result.Tenant.TenantSlug, result.Role, h.cookieConfig)

	// Generate CSRF token
	csrfToken, err := middleware.GenerateCSRFToken()
	if err != nil {
		h.logger.Error("failed to generate CSRF token", "error", err)
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	middleware.SetCSRFTokenCookie(w, csrfToken, h.csrfConfig)

	resp := AcceptInvitationWithRefreshResponse{
		AccessToken:  result.AccessToken,
		RefreshToken: result.RefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    expiresIn,
		TenantID:     result.Tenant.TenantID,
		TenantSlug:   result.Tenant.TenantSlug,
		TenantName:   result.Tenant.TenantName,
		Role:         rolekey.Key(result.Role),
	}

	h.logger.Info("invitation accepted with refresh token",
		"tenant_id", result.Tenant.TenantID,
		"tenant_name", result.Tenant.TenantName,
	)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

// VerifyEmailRequest is the request body for email verification.
type VerifyEmailRequest struct {
	Token string `json:"token" validate:"required"`
}

// VerifyEmail handles email verification.
// @Summary      Verify email
// @Description  Verifies user email with token
// @Tags         Authentication
// @Accept       json
// @Produce      json
// @Param        request  body      VerifyEmailRequest  true  "Verification token"
// @Success      200  {object}  map[string]string
// @Failure      400  {object}  map[string]string
// @Router       /auth/verify-email [post]
func (h *LocalAuthHandler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req VerifyEmailRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		apierror.ValidationFailed("Validation failed", err).WriteJSON(w)
		return
	}

	if err := h.authService.VerifyEmail(r.Context(), req.Token); err != nil {
		h.handleAuthError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "Email verified successfully",
	})
}

// ForgotPasswordRequest is the request body for forgot password.
type ForgotPasswordRequest struct {
	Email string `json:"email" validate:"required,email"`
}

// ForgotPassword handles forgot password request.
// @Summary      Forgot password
// @Description  Sends password reset email. The answer is the same whether or not the address has an account. When the server cannot send email nothing is issued, so an administrator's one-time setup or reset link for the account keeps working: ask an administrator for a link.
// @Tags         Authentication
// @Accept       json
// @Produce      json
// @Param        request  body      ForgotPasswordRequest  true  "Email address"
// @Success      200  {object}  map[string]string
// @Router       /auth/forgot-password [post]
func (h *LocalAuthHandler) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	var req ForgotPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		apierror.ValidationFailed("Validation failed", err).WriteJSON(w)
		return
	}

	// SECURITY (anti-enumeration, AUTHZ-6): the answer is the same whether or
	// not the email has an account, and so is its latency: the whole lookup,
	// the token write and the email run after the response, detached from
	// the request.
	h.sendResetLinkAsync(r, req.Email)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "If the email exists, a password reset link has been sent",
	})
}

// sendResetLinkAsync issues a password reset token for email (when it has a
// local account) and emails the link, after the response and detached from
// the request, so neither the lookup nor the email shows in the latency.
func (h *LocalAuthHandler) sendResetLinkAsync(r *http.Request, email string) {
	// Without email nothing is issued: a reset token that cannot be sent is of
	// no use, and storing it would start the wait before the next mail.
	// The answer stays the same (anti-enumeration).
	if !h.EmailDeliveryAvailable() {
		return
	}
	ipAddress := getClientIP(r)
	resetDuration := h.authConfig.PasswordResetDuration
	safego.Go(h.logger, "auth:password-reset", func() {
		// Detach from the request context (which is canceled once we
		// respond) but keep request-scoped values for tracing.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
		defer cancel()
		result, err := h.authService.ForgotPassword(ctx, auth.ForgotPasswordInput{Email: email})
		if err != nil {
			h.logger.Error("password reset request failed", "error", logger.SanitizeError(err))
			return
		}
		if result == nil || result.Token == "" || h.emailService == nil {
			return
		}
		if err := h.emailService.SendPasswordResetEmail(ctx, email, "", result.Token, resetDuration, ipAddress); err != nil {
			h.logger.Error("failed to send password reset email",
				"email", logger.SanitizeValue(email),
				"error", logger.SanitizeError(err),
			)
			// The send may have failed by running out of time, so the
			// release has its own.
			releaseCtx, releaseCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
			defer releaseCancel()
			if rerr := h.authService.ReleaseResetLink(releaseCtx, result.Token); rerr != nil {
				h.logger.Error("failed to withdraw the unsent password reset link", "error", logger.SanitizeError(rerr))
			}
		}
	})
}

// EmailDeliveryAvailable reports whether this server can send email. When it
// cannot, forgot-password and resend-verification do nothing and the UI says
// so instead of promising an email.
func (h *LocalAuthHandler) EmailDeliveryAvailable() bool {
	return h.emailService != nil && h.emailService.IsConfigured()
}

// ResendVerificationRequest is the body of POST /auth/resend-verification.
type ResendVerificationRequest struct {
	Email string `json:"email" validate:"required,email"`
}

// ResendVerification sends a new verification link.
// @Summary      Resend the email verification link
// @Description  Emails a new verification link to an unverified local account; the previous link stops working. The answer is always 202 with the same body, whether or not the address has an account, is verified, or was mailed less than 2 minutes ago (one email per address per 2 minutes, plus the per-IP limit). When the server cannot send email nothing is sent: ask an administrator to mark the address verified.
// @Tags         Authentication
// @Accept       json
// @Produce      json
// @Param        request  body      ResendVerificationRequest  true  "Email address"
// @Success      202  {object}  map[string]string
// @Failure      400  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /auth/resend-verification [post]
func (h *LocalAuthHandler) ResendVerification(w http.ResponseWriter, r *http.Request) {
	var req ResendVerificationRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		apierror.ValidationFailed("Validation failed", err).WriteJSON(w)
		return
	}

	// SECURITY (anti-enumeration): the answer and its latency do not depend
	// on the address; the lookup, the token write and the email run after
	// the response.
	if h.EmailDeliveryAvailable() {
		duration := h.authConfig.EmailVerificationDuration
		safego.Go(h.logger, "auth:resend-verification", func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
			defer cancel()
			res, err := h.authService.ResendVerification(ctx, req.Email)
			if err != nil {
				h.logger.Error("resend verification failed", "error", logger.SanitizeError(err))
				return
			}
			if res == nil {
				return
			}
			if err := h.emailService.SendVerificationEmail(ctx, req.Email, res.UserName, res.Token, duration); err != nil {
				h.logger.Error("failed to send verification email", "error", logger.SanitizeError(err))
			}
		})
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "If the address has an account that is not verified yet, a new link has been sent",
	})
}

// deviceToken is the request's known-browser cookie, or "".
func (h *LocalAuthHandler) deviceToken(r *http.Request) string {
	return setupTokenFromCookie(r, signInDeviceCookie, h.cookieConfig.Secure)
}

// ResetPasswordRequest is the request body for password reset.
type ResetPasswordRequest struct {
	Token       string `json:"token" validate:"required"`
	NewPassword string `json:"new_password" validate:"required,min=8,max=128"`
	// RevokeAPIKeys also revokes every API key the person owns. Connected
	// applications are always revoked.
	RevokeAPIKeys bool `json:"revoke_api_keys"`
	// Email is the address the link named, when it named one. A pair that is
	// not the token's account is refused like an invalid link.
	Email string `json:"email,omitempty" validate:"omitempty,max=320"`
}

// ResetPassword handles password reset.
// @Summary      Reset password
// @Description  Resets password using token
// @Tags         Authentication
// @Accept       json
// @Produce      json
// @Description  Also revokes the account's sessions and connected applications (MCP) in every organization; API keys too when revoke_api_keys is true.
// @Param        request  body      ResetPasswordRequest  true  "Reset token, new password, revoke_api_keys"
// @Success      200  {object}  map[string]string
// @Failure      400  {object}  map[string]string
// @Router       /auth/reset-password [post]
func (h *LocalAuthHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	var req ResetPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		apierror.ValidationFailed("Validation failed", err).WriteJSON(w)
		return
	}

	device := ""
	if err := h.authService.ResetPassword(r.Context(), auth.ResetPasswordInput{
		Token:          req.Token,
		NewPassword:    req.NewPassword,
		RevokeAPIKeys:  req.RevokeAPIKeys,
		Email:          req.Email,
		IPAddress:      getClientIP(r),
		UserAgent:      r.UserAgent(),
		DeviceToken:    h.deviceToken(r),
		NewDeviceToken: &device,
	}); err != nil {
		h.handleAuthError(w, err)
		return
	}

	setSignInDeviceCookie(w, signInDeviceCookie, device, h.cookieConfig.Secure)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "Password reset successfully. Sessions and connected apps have been signed out.",
	})
}

// ChangePasswordRequest is the request body for changing password.
type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password" validate:"required"`
	NewPassword     string `json:"new_password" validate:"required,min=8,max=128"`
	// RevokeAPIKeys also revokes every API key the person owns. Connected
	// applications are always revoked.
	RevokeAPIKeys bool `json:"revoke_api_keys"`
}

// ChangePassword handles password change for authenticated users.
// @Summary      Change password
// @Description  Changes password for authenticated user
// @Tags         Authentication
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Description  Signs out the other sessions and revokes connected applications (MCP) in every organization; API keys too when revoke_api_keys is true.
// @Param        request  body      ChangePasswordRequest  true  "Current and new password, revoke_api_keys"
// @Success      200  {object}  map[string]string
// @Failure      400  {object}  map[string]string
// @Failure      401  {object}  map[string]string
// @Router       /users/me/change-password [post]
func (h *LocalAuthHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())
	if userID == "" {
		apierror.Unauthorized("User not authenticated").WriteJSON(w)
		return
	}

	var req ChangePasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		apierror.ValidationFailed("Validation failed", err).WriteJSON(w)
		return
	}

	if err := h.authService.ChangePassword(r.Context(), userID, auth.ChangePasswordInput{
		CurrentPassword:  req.CurrentPassword,
		NewPassword:      req.NewPassword,
		CurrentSessionID: middleware.GetSessionID(r.Context()),
		RevokeAPIKeys:    req.RevokeAPIKeys,
		IPAddress:        getClientIP(r),
		UserAgent:        r.UserAgent(),
	}); err != nil {
		h.handleAuthError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "Password changed successfully. Your other sessions and connected apps have been signed out.",
	})
}

// SessionsResponse is the response body for listing sessions.
type SessionsResponse struct {
	Sessions []auth.SessionInfo `json:"sessions"`
	// ActiveAPIKeys is how many API keys the person owns (every
	// organization): the "Also revoke API keys (N)" checkbox shows it.
	ActiveAPIKeys int `json:"active_api_keys"`
}

// ListSessions lists all active sessions for the authenticated user.
// @Summary      List sessions
// @Description  Lists all active sessions
// @Tags         Authentication
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  SessionsResponse
// @Failure      401  {object}  map[string]string
// @Router       /users/me/sessions [get]
func (h *LocalAuthHandler) ListSessions(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())
	if userID == "" {
		apierror.Unauthorized("User not authenticated").WriteJSON(w)
		return
	}

	currentSessionID := middleware.GetSessionID(r.Context())

	sessions, err := h.sessionService.ListUserSessions(r.Context(), userID, currentSessionID)
	if err != nil {
		apierror.InternalError(err).WriteJSON(w)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(SessionsResponse{
		Sessions:      sessions,
		ActiveAPIKeys: h.sessionService.ActiveAPIKeys(r.Context(), userID),
	})
}

// RevokeSession revokes a specific session.
// @Summary      Revoke session
// @Description  Revokes a specific session by ID
// @Tags         Authentication
// @Produce      json
// @Security     BearerAuth
// @Param        sessionId  path      string  true  "Session ID"
// @Success      200  {object}  map[string]string
// @Failure      400  {object}  map[string]string
// @Failure      401  {object}  map[string]string
// @Router       /users/me/sessions/{sessionId} [delete]
func (h *LocalAuthHandler) RevokeSession(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())
	if userID == "" {
		apierror.Unauthorized("User not authenticated").WriteJSON(w)
		return
	}

	// Get session ID from URL path
	sessionID := r.PathValue("sessionId")
	if sessionID == "" {
		apierror.BadRequest("Session ID is required").WriteJSON(w)
		return
	}

	if err := h.sessionService.RevokeSession(r.Context(), userID, sessionID); err != nil {
		h.handleAuthError(w, err)
		return
	}
	h.authService.LogSessionRevoked(r.Context(), selfAuditContext(r), sessionID, false)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"message": "Session revoked successfully",
	})
}

// RevokeAllSessions revokes all sessions except the current one.
// @Summary      Revoke all sessions
// @Description  Revokes all sessions except current, and the person's connected applications (MCP) in every organization. API keys too when revoke_api_keys=true.
// @Tags         Authentication
// @Produce      json
// @Security     BearerAuth
// @Param        revoke_api_keys  query  bool  false  "Also revoke every API key the person owns"
// @Success      200  {object}  map[string]any
// @Failure      401  {object}  map[string]string
// @Router       /users/me/sessions [delete]
func (h *LocalAuthHandler) RevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	userID := middleware.GetUserID(r.Context())
	if userID == "" {
		apierror.Unauthorized("User not authenticated").WriteJSON(w)
		return
	}

	currentSessionID := middleware.GetSessionID(r.Context())

	res, err := h.sessionService.SignOutEverywhere(r.Context(), userID, currentSessionID, r.URL.Query().Get("revoke_api_keys") == "true")
	if err != nil {
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	h.authService.LogSessionRevoked(r.Context(), selfAuditContext(r), "", true)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]any{
		"message":                "All other sessions and connected apps revoked successfully",
		"connected_apps_revoked": true,
		"api_keys_revoked":       res.APIKeysRevoked,
	})
}

// AuthInfoResponse is the response body for auth info.
type AuthInfoResponse struct {
	Provider            string `json:"provider"`
	RegistrationEnabled bool   `json:"registration_enabled"`
}

// Info returns authentication provider information.
// @Summary      Auth info
// @Description  Returns authentication provider information
// @Tags         Authentication
// @Produce      json
// @Success      200  {object}  AuthInfoResponse
// @Router       /auth/info [get]
func (h *LocalAuthHandler) Info(w http.ResponseWriter, r *http.Request) {
	resp := AuthInfoResponse{
		Provider:            string(h.authConfig.Provider),
		RegistrationEnabled: h.registrationEnabled(r),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

// minPasswordLength is the configured minimum (the default when unset).
func (h *LocalAuthHandler) minPasswordLength() int {
	if h.authConfig.PasswordMinLength > 0 {
		return h.authConfig.PasswordMinLength
	}
	return password.MinLengthDefault
}

// handleAuthError handles authentication errors and returns appropriate HTTP responses.
func (h *LocalAuthHandler) handleAuthError(w http.ResponseWriter, err error) {
	// Limit answers carry the numbers; the coded table covers every other
	// refusal (auth_error_codes.go).
	if WriteLimitError(w, err) || writeAuthTableError(w, err) {
		return
	}
	switch {
	// Password validation errors
	case errors.Is(err, password.ErrPasswordTooShort):
		apierror.New(http.StatusBadRequest, "PASSWORD_TOO_SHORT", fmt.Sprintf("Password is too short (minimum %d characters)", h.minPasswordLength())).WriteJSON(w)
	case errors.Is(err, password.ErrPasswordTooLong):
		apierror.New(http.StatusBadRequest, "PASSWORD_TOO_LONG", fmt.Sprintf("Password is too long (maximum %d bytes; a letter with an accent counts as 2 or more)", password.MaxBytes)).WriteJSON(w)
	case errors.Is(err, password.ErrPasswordCommon):
		apierror.New(http.StatusBadRequest, "PASSWORD_BREACHED", "This password appears in lists of breached passwords. Choose another one.").WriteJSON(w)
	case errors.Is(err, password.ErrPasswordNoUppercase):
		apierror.New(http.StatusBadRequest, "PASSWORD_NO_UPPERCASE", "Password must contain at least one uppercase letter").WriteJSON(w)
	case errors.Is(err, password.ErrPasswordNoLowercase):
		apierror.New(http.StatusBadRequest, "PASSWORD_NO_LOWERCASE", "Password must contain at least one lowercase letter").WriteJSON(w)
	case errors.Is(err, password.ErrPasswordNoNumber):
		apierror.New(http.StatusBadRequest, "PASSWORD_NO_NUMBER", "Password must contain at least one number").WriteJSON(w)
	case errors.Is(err, password.ErrPasswordNoSpecial):
		apierror.New(http.StatusBadRequest, "PASSWORD_NO_SPECIAL", "Password must contain at least one special character").WriteJSON(w)
	// Generic validation and conflict errors
	// Use safe error messages to prevent information leakage
	case errors.Is(err, shared.ErrConflict):
		apierror.SafeConflict(err).WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.SafeBadRequest(err).WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		// A lookup miss (e.g. an unknown invitation token) is a client
		// error, not a server one.
		apierror.NotFound("").WriteJSON(w)
	default:
		h.logger.Error("auth error", "error", err)
		apierror.InternalError(err).WriteJSON(w)
	}
}

// getClientIP extracts the client IP address from the request.
//
// SECURITY (S-4): Forwarding headers are honored only when the immediate
// TCP peer sits in the trusted-proxy CIDR allowlist. Without this guard
// attackers could spoof X-Forwarded-For to attribute brute-force / abuse
// attempts to fake IPs in the audit log.
//
// trustedProxiesForAuth is set during server bootstrap. If nil (tests,
// direct-Internet deployments) only r.RemoteAddr is honored.
func getClientIP(r *http.Request) string {
	return httpsec.ClientIP(r, trustedProxiesForAuth)
}

// trustedProxiesForAuth is the package-level proxy allowlist used by
// auth-handler audit code. Wired once at startup via SetAuthTrustedProxies.
var trustedProxiesForAuth *httpsec.TrustedProxySet //nolint:gochecknoglobals // set once at startup

// SetAuthTrustedProxies configures the trusted-proxy set used by the
// auth handler's IP attribution. Call once during server bootstrap.
func SetAuthTrustedProxies(set *httpsec.TrustedProxySet) {
	trustedProxiesForAuth = set
}

// AccountTokenRequest authenticates POST /auth/account-token; refresh_token
// may be omitted when the cookie and the CSRF pair are sent.
type AccountTokenRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// AccountTokenResponse is an access token without a tenant. The rotated
// refresh token is set in its httpOnly cookie only.
type AccountTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
}

// AccountToken mints an account-only access token for any signed-in person,
// member of an organization or not (docs/architecture/tenantless-account-space.md).
// @Summary      Account-only access token
// @Description  For any signed-in account: an access token without a tenant that reaches only the account routes (profile, security, sessions, sign-in methods, preferences, invitations, creating an organization where allowed). Every other route refuses it with 401 TENANT_REQUIRED; an organization's data needs that organization's token from /auth/token, which applies its sign-in rules. Bound to the same session as the refresh token. Rotates the refresh token.
// @Tags         Authentication
// @Accept       json
// @Produce      json
// @Param        request  body      AccountTokenRequest  false  "Refresh token (or cookie + CSRF)"
// @Success      200  {object}  AccountTokenResponse
// @Failure      401  {object}  apierror.Error
// @Router       /auth/account-token [post]
func (h *LocalAuthHandler) AccountToken(w http.ResponseWriter, r *http.Request) {
	var req AccountTokenRequest
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req)
	refreshToken, ok := h.refreshTokenFrom(w, r, req.RefreshToken)
	if !ok {
		return
	}
	if refreshToken == "" {
		apierror.Unauthorized("refresh_token is required (in body or cookie)").WriteJSON(w)
		return
	}
	result, err := h.authService.AccountToken(r.Context(), auth.AccountTokenInput{
		RefreshToken:  refreshToken,
		UserAgent:     r.UserAgent(),
		ClientBinding: refreshClientBinding(r),
	})
	if err != nil {
		h.handleAuthError(w, err)
		return
	}
	SetRefreshTokenCookie(w, result.RefreshToken, time.Now().Add(h.authConfig.RefreshTokenDuration), h.cookieConfig)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(AccountTokenResponse{
		AccessToken: result.AccessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int64(h.authConfig.AccessTokenDuration.Seconds()),
	})
}
