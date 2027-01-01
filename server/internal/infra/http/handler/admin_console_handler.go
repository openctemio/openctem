package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/platformrole"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/password"
)

// Cookie paths: the pending-MFA cookie only reaches the auth endpoints, the
// session and CSRF cookies only the admin API. The console reads its CSRF
// token from the sign-in and validate responses, never from a cookie.
const (
	adminAuthPath = "/api/v1/admin/auth"
	adminAPIPath  = "/api/v1/admin"
)

// AdminConsoleHandler serves platform admin console login (RFC-022).
type AdminConsoleHandler struct {
	svc          *adminconsole.Service
	cookieSecure bool
	logger       *logger.Logger

	// captcha and loginFailures add the same CAPTCHA after repeated failed
	// sign-ins as the tenant /login (counted per client address, under a
	// console-only key).
	captcha       Captcha
	loginFailures LoginFailureCounter

	// approvals is the four-eyes gate of the catastrophic actions this
	// handler serves (a new super admin, security keys off, the
	// administrators' identity provider removed or relaxed).
	approvals approvalGate

	// roles and second give a new administrator a platform role.
	roles  *platformrole.Service
	second secondApprovalSwitch
}

// WithApprovals wires the four-eyes gate.
func (h *AdminConsoleHandler) WithApprovals(g approvalGate) *AdminConsoleHandler {
	h.approvals = g
	return h
}

// SetLoginGuard wires the CAPTCHA and the failed-sign-in counter on the
// console's /login.
func (h *AdminConsoleHandler) SetLoginGuard(c Captcha, f LoginFailureCounter) {
	h.captcha, h.loginFailures = c, f
}

func consoleFailureKey(ip string) string {
	if ip == "" {
		return ""
	}
	return "console:" + httpsec.NetworkKey(ip)
}

// NewAdminConsoleHandler creates the handler. cookieSecure mirrors
// AUTH_COOKIE_SECURE (true in production, behind HTTPS).
func NewAdminConsoleHandler(svc *adminconsole.Service, cookieSecure bool, log *logger.Logger) *AdminConsoleHandler {
	return &AdminConsoleHandler{svc: svc, cookieSecure: cookieSecure, logger: log.With("handler", "admin_console")}
}

// AdminConsoleLoginRequest is the console's own first factor: the account's
// email and password.
type AdminConsoleLoginRequest struct {
	Email        string `json:"email"`
	Password     string `json:"password"`
	CaptchaToken string `json:"captcha_token,omitempty"`
}

// AdminLoginResponse tells the client which second step follows.
type AdminLoginResponse struct {
	Status     string `json:"status"`
	OTPAuthURI string `json:"otpauth_uri,omitempty"`
	Secret     string `json:"secret,omitempty"`
	// Methods lists the second factors this administrator may use, in order
	// of preference: webauthn, totp, recovery_code.
	Methods []string `json:"methods,omitempty"`
	// AccountCodeRequired (enrolment of an administrator promoted from an
	// existing account): send account_code with the code on POST /auth/mfa.
	AccountCodeRequired bool `json:"account_code_required,omitempty"`
}

// AdminMFARequest is the TOTP step.
type AdminMFARequest struct {
	Code string `json:"code"`
	// AccountCode is a fresh code from the account's own authenticator app,
	// needed only for the first enrolment of a promoted administrator.
	AccountCode string `json:"account_code,omitempty"`
}

// AdminProvisionRequest makes someone a platform administrator.
type AdminProvisionRequest struct {
	Email string `json:"email"`
	Name  string `json:"name"`
	Role  string `json:"role"`
	// BreakGlass makes a local emergency-access administrator (super_admin only).
	BreakGlass bool `json:"break_glass"`
	// Reason (optional, 1 to 1000 characters after trimming) is kept in the
	// audit record and in the four-eyes gate's record.
	Reason string `json:"reason,omitempty"`
	// PlatformRole, when set, also gives the new administrator this platform
	// role (needs platform:roles:assign and a reason of 10 to 500 characters).
	PlatformRole string `json:"platform_role,omitempty"`
}

// AdminChangePasswordRequest changes the signed-in administrator's password.
type AdminChangePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// AdminProvisionResponse returns the new administrator and how the invitation
// was delivered. It never carries a password: the administrator chooses their
// own with the emailed link. invitation_url is set only when the platform cannot
// send mail and the role may be handed the link (a non-super role, or any role
// while approvals are off); it is shown once and cannot be fetched again.
type AdminProvisionResponse struct {
	Admin ValidateResponse `json:"admin"`
	// InvitationEmailed: the set-password link was sent to the new address.
	InvitationEmailed bool `json:"invitation_emailed"`
	// InvitationFailed: mail is configured but the send failed; no link is
	// returned. The administrator can use "forgot password" on the sign-in page.
	InvitationFailed bool       `json:"invitation_failed,omitempty"`
	InvitationURL    string     `json:"invitation_url,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
}

// CodeInvitationNeedsEmail refuses a new super admin while approvals are on and
// the platform cannot send e-mail.
const CodeInvitationNeedsEmail apierror.Code = "INVITATION_NEEDS_EMAIL"

func writeInvitationNeedsEmail(w http.ResponseWriter) {
	apierror.New(http.StatusConflict, CodeInvitationNeedsEmail,
		"Approvals are on, so a new super admin is invited by e-mail, and the platform cannot send e-mail. Configure e-mail, or run `bootstrap-admin invite -email=<address> -role=super_admin` on the host.").WriteJSON(w)
}

func clientInfo(r *http.Request) adminconsole.ClientInfo {
	return adminconsole.ClientInfo{IP: middleware.ClientIP(r), UserAgent: r.UserAgent()}
}

// signInClientInfo is clientInfo with the browser's setup token, for the two
// routes that start a sign-in.
func (h *AdminConsoleHandler) signInClientInfo(r *http.Request) adminconsole.ClientInfo {
	c := clientInfo(r)
	c.SetupToken = setupTokenFromCookie(r, adminMFASetupCookie, h.cookieSecure)
	c.DeviceToken = setupTokenFromCookie(r, adminSignInDeviceCookie, h.cookieSecure)
	return c
}

// setPendingCookies keeps the started sign-in in the browser: its pending
// token and, when an authenticator is being set up, the setup token.
func (h *AdminConsoleHandler) setPendingCookies(w http.ResponseWriter, res *adminconsole.LoginResult) {
	h.setCookie(w, middleware.AdminMFACookie, res.PendingToken, adminAuthPath, int(admin.PendingMFATTL.Seconds()), true)
	if res.SetupToken != "" {
		setSetupTokenCookie(w, adminMFASetupCookie, res.SetupToken, adminconsole.SetupTokenTTL, h.cookieSecure)
	}
	w.Header().Set("Cache-Control", "no-store")
}

// setCookie writes an admin console cookie. admin_session, admin_mfa and
// admin_csrf are HttpOnly (admin_session is forced so a caller can never weaken
// it) and scoped to the console API. The console's pages echo the CSRF token
// in a header; they get it in the body of the sign-in and validate responses,
// so no console secret is ever readable in document.cookie (on a second port
// of the tenant host the two sites share the host's cookies).
// Secure follows AUTH_COOKIE_SECURE (required in production) and SameSite is
// always Strict: the console never needs its cookies on cross-site requests.
func (h *AdminConsoleHandler) setCookie(w http.ResponseWriter, name, value, path string, maxAge int, httpOnly bool) {
	effectiveHTTPOnly := httpOnly
	if name == middleware.AdminSessionCookie {
		effectiveHTTPOnly = true
	}

	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		HttpOnly: effectiveHTTPOnly,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *AdminConsoleHandler) clearCookie(w http.ResponseWriter, name, path string, httpOnly bool) {
	h.setCookie(w, name, "", path, -1, httpOnly)
}

// Login handles POST /api/v1/admin/auth/login: the console's own sign-in,
// on the console's origin. It answers which TOTP step follows and sets the
// pending admin_mfa cookie.
// @Summary Sign in to the platform admin console
// @Description The administrator's account email and password (the same account and password policy as everywhere, checked with the same lockout), then the console's own second factor. Independent of any tenant sign-in. A wrong password and an unknown email answer the same 401.
// @Tags Admin Auth
// @Accept json
// @Produce json
// @Param request body AdminConsoleLoginRequest true "Email and password"
// @Success 200 {object} AdminLoginResponse
// @Failure 401 {object} apierror.Error "Wrong email or password, or not an active unlocked platform administrator (one answer)"
// @Failure 403 {object} apierror.Error "CAPTCHA required"
// @Router /admin/auth/login [post]
func (h *AdminConsoleHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req AdminConsoleLoginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	ip := getClientIP(r)
	key := consoleFailureKey(ip)
	if captchaNeeded(r.Context(), h.captcha, h.loginFailures, key, h.logger) {
		ok, cerr := h.captcha.Verify(r.Context(), strings.TrimSpace(req.CaptchaToken), ip)
		if cerr != nil || !ok {
			apierror.New(http.StatusForbidden, CodeCaptchaRequired,
				"Complete the security check and try again.").WriteJSON(w)
			return
		}
	}
	res, err := h.svc.Start(r.Context(), req.Email, req.Password, h.signInClientInfo(r))
	if err != nil {
		switch {
		// A wrong password, an unknown email, a tenant account that is not an
		// administrator and an inactive or locked one all answer the same, so
		// the sign-in is not an oracle for a tenant password.
		case errors.Is(err, admin.ErrInvalidCredentials), errors.Is(err, admin.ErrNotPlatformAdmin), errors.Is(err, admin.ErrAccountLocked):
			if h.loginFailures != nil && key != "" {
				if rerr := h.loginFailures.Record(r.Context(), key); rerr != nil {
					h.logger.Warn("record failed console sign-in", "error", rerr)
				}
			}
			apierror.Unauthorized("Wrong email or password").WriteJSON(w)
		default:
			h.logger.Error("admin console sign-in", "error", err)
			apierror.InternalError(err).WriteJSON(w)
		}
		return
	}
	// The failure counter is not cleared on success: a success must not reset
	// the count an attacker is building against the address (the entries decay
	// with LoginFailureWindow).
	h.setPendingCookies(w, res)
	writeJSON(w, http.StatusOK, AdminLoginResponse{Status: string(res.Status), OTPAuthURI: res.OTPAuthURI, Secret: res.Secret, Methods: res.Methods, AccountCodeRequired: res.AccountCodeRequired})
}

// Provision handles POST /api/v1/admin/administrators (super admin).
// @Summary Make someone a platform administrator
// @Description Creates a local account for the email (an email that already has an account is refused) with no password, and emails the new administrator a single-use set-password link valid for 24 hours. No password is ever returned. Without platform e-mail the link is returned once, only for a non-super role or while four-eyes approvals are off; a new super admin is refused while approvals are on. An optional reason is kept in the audit record. platform_role gives the new administrator an additional platform role in the same request (needs platform.roles.assign and a reason of 10 to 500 characters); when the role cannot be given, nobody is created.
// @Tags Admin Users
// @Accept json
// @Produce json
// @Param request body AdminProvisionRequest true "Administrator"
// @Success 201 {object} AdminProvisionResponse
// @Failure 400 {object} apierror.Error "Bad Request"
// @Failure 403 {object} apierror.Error "Fresh step-up required, or the caller may not give this role"
// @Failure 409 {object} apierror.Error "Already an administrator, the email has an account, or a new super admin needs e-mail delivery while approvals are on, or the role needs a second approval (ROLE_NEEDS_APPROVAL)"
// @Security BearerAuth
// @Router /admin/administrators [post]
func (h *AdminConsoleHandler) Provision(w http.ResponseWriter, r *http.Request) {
	actor := middleware.MustGetAdminUser(r.Context())
	var req AdminProvisionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminActionReasonBody)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	reason, ok := adminActionReason(w, req.Reason)
	if !ok {
		return
	}
	role := admin.AdminRole(req.Role)
	if req.Role == "" {
		role = admin.AdminRoleReadonly
	}
	if !role.IsValid() {
		apierror.BadRequest("role must be super_admin, ops_admin or readonly").WriteJSON(w)
		return
	}
	var extra *newAdminRole
	if req.PlatformRole != "" {
		if extra, ok = h.newRole(w, r, actor, role, req.BreakGlass, req.PlatformRole, reason); !ok {
			return
		}
	}
	// While approvals are on, a new super admin is invited by e-mail only: with
	// no e-mail the link would reach the person who asked, who could then sign
	// in as the account the second administrator approves. Checked before an
	// approval is spent, so none is consumed.
	if role == admin.AdminRoleSuperAdmin && h.approvals != nil && !h.svc.CanSendInvitation(r.Context()) {
		active, aerr := h.approvals.Active(r.Context(), actor)
		if aerr != nil {
			h.logger.Error("four-eyes status", "error", sanitizeLogField(aerr.Error()))
			apierror.ServiceUnavailable("The approval check could not run, so the change was not made. Try again.").WriteJSON(w)
			return
		}
		if active {
			writeInvitationNeedsEmail(w)
			return
		}
	}
	// A new super admin needs a second super admin's approval.
	var grant *adminapproval.Grant
	if role == admin.AdminRoleSuperAdmin {
		target := "email:" + strings.ToLower(strings.TrimSpace(req.Email))
		if !admin.ApprovalGrantSuperAdmin.ValidTarget(target) {
			apierror.BadRequest("a valid email is required").WriteJSON(w)
			return
		}
		if grant, ok = requireSecondApprovalWithReason(w, r, h.approvals, actor, admin.ApprovalGrantSuperAdmin, target, reason, h.logger); !ok {
			return
		}
	}
	in := adminconsole.ProvisionInput{
		Email: req.Email, Name: req.Name, Role: role, BreakGlass: req.BreakGlass, Reason: reason,
		// A grant that is not the single-admin fallback means approvals are on.
		ApprovalsActive: grant != nil && !grant.SingleAdmin,
	}
	if extra != nil {
		in.PlatformRole = extra
	}
	res, err := h.svc.Provision(r.Context(), actor, in, clientInfo(r))
	if err != nil {
		releaseSecondApproval(r, h.approvals, actor, grant)
		switch {
		case errors.Is(err, errAnswered):
		case errors.Is(err, platformrole.ErrAuditUnavailable), errors.Is(err, platformrole.ErrUnknownRole):
			writePlatformRoleError(w, err, h.logger)
		case errors.Is(err, admin.ErrAdminAlreadyExists), errors.Is(err, admin.ErrUserAlreadyAdmin):
			apierror.Conflict("This person is already a platform administrator").WriteJSON(w)
		case errors.Is(err, adminconsole.ErrInvitationNeedsEmail):
			writeInvitationNeedsEmail(w)
		case errors.Is(err, admin.ErrEmailHasAccount):
			// The console offers to promote the existing account instead
			// (admin_promotion_handler.go); the code tells it when.
			apierror.New(http.StatusConflict, CodeEmailHasAccount,
				"This email already has an account. A platform administrator uses a separate account, so a stolen everyday login cannot run the platform. Use another address for the same person, such as name+admin@company.com.").WriteJSON(w)
		case shared.IsValidation(err):
			apierror.BadRequest(sanitizeLogField(err.Error())).WriteJSON(w)
		default:
			h.logger.Error("provision administrator", "error", sanitizeLogField(err.Error()))
			apierror.InternalError(err).WriteJSON(w)
		}
		return
	}
	a := res.Admin
	expires := res.ExpiresAt
	// The link is a credential for the new account: never cached.
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, AdminProvisionResponse{
		Admin: ValidateResponse{
			ID: a.ID().String(), Email: a.Email(), Name: a.Name(), Role: string(a.Role()),
			IsBreakGlass: a.IsBreakGlass(), PasswordChangeRequired: a.PasswordChangeRequired(),
		},
		InvitationEmailed: res.Emailed,
		InvitationFailed:  res.EmailFailed,
		InvitationURL:     res.SetupLink,
		ExpiresAt:         &expires,
	})
}

// ChangePassword handles POST /api/v1/admin/auth/password.
// @Summary Change your own password
// @Description Changes the signed-in administrator's password (their sign-in account's). Every /login and console session of the account ends, so the administrator signs in again.
// @Tags Admin Auth
// @Accept json
// @Param request body AdminChangePasswordRequest true "Current and new password"
// @Success 204 "No Content"
// @Failure 400 {object} apierror.Error "Wrong current password, or the new one does not meet the policy"
// @Failure 401 {object} apierror.Error "No console session"
// @Router /admin/auth/password [post]
func (h *AdminConsoleHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	a := middleware.MustGetAdminUser(r.Context())
	var req AdminChangePasswordRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil ||
		req.CurrentPassword == "" || req.NewPassword == "" {
		apierror.BadRequest("current_password and new_password are required").WriteJSON(w)
		return
	}
	if err := h.svc.ChangePassword(r.Context(), a, req.CurrentPassword, req.NewPassword, clientInfo(r)); err != nil {
		switch {
		case errors.Is(err, auth.ErrPasswordMismatch):
			apierror.BadRequest("Current password is incorrect").WriteJSON(w)
		case errors.Is(err, password.ErrPasswordTooShort), errors.Is(err, password.ErrPasswordNoUppercase),
			errors.Is(err, password.ErrPasswordNoLowercase), errors.Is(err, password.ErrPasswordNoNumber),
			errors.Is(err, password.ErrPasswordNoSpecial), errors.Is(err, password.ErrPasswordCommon),
			errors.Is(err, password.ErrPasswordTooLong):
			apierror.BadRequest("The new password does not meet the password policy: " + sanitizeLogField(errors.Unwrap(err).Error())).WriteJSON(w)
		default:
			h.logger.Error("admin change password", "error", sanitizeLogField(err.Error()))
			apierror.InternalError(err).WriteJSON(w)
		}
		return
	}
	h.clearCookie(w, middleware.AdminSessionCookie, adminAPIPath, true)
	h.clearCSRFCookies(w)
	w.WriteHeader(http.StatusNoContent)
}

// VerifyMFA handles POST /api/v1/admin/auth/mfa (TOTP step). On success it
// issues the session and CSRF cookies and returns the admin's profile.
// @Summary Admin console login (TOTP step)
// @Description Verifies the TOTP code for the pending login (admin_mfa cookie) and issues the admin_session and admin_csrf cookies. On first login this also completes authenticator enrollment.
// @Tags Admin Auth
// @Accept json
// @Produce json
// @Param request body AdminMFARequest true "TOTP code"
// @Success 200 {object} ValidateResponse
// @Failure 400 {object} apierror.Error "Bad Request"
// @Failure 401 {object} apierror.Error "Invalid or expired verification code"
// @Router /admin/auth/mfa [post]
func (h *AdminConsoleHandler) VerifyMFA(w http.ResponseWriter, r *http.Request) {
	var req AdminMFARequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || req.Code == "" {
		apierror.BadRequest("code is required").WriteJSON(w)
		return
	}
	pending := ""
	if c, err := r.Cookie(middleware.AdminMFACookie); err == nil {
		pending = c.Value
	}
	token, a, err := h.svc.VerifyMFAWithAccountCode(r.Context(), pending, req.Code, req.AccountCode, clientInfo(r))
	if err != nil {
		if errors.Is(err, admin.ErrPromotionAccountCodeRequired) {
			apierror.New(http.StatusBadRequest, CodeAccountCodeRequired,
				"Also enter a code from the authenticator app of your account.").WriteJSON(w)
			return
		}
		if errors.Is(err, admin.ErrInvalidMFACode) {
			apierror.Unauthorized("Invalid or expired verification code").WriteJSON(w)
			return
		}
		if errors.Is(err, admin.ErrIdPSignInRequired) {
			apierror.New(http.StatusForbidden, codeIdPSignInRequired,
				"Sign in to the admin console with the identity provider").WriteJSON(w)
			return
		}
		if errors.Is(err, admin.ErrWebAuthnRequired) {
			apierror.New(http.StatusForbidden, codeWebAuthnRequired, "Use your security key or passkey").WriteJSON(w)
			return
		}
		h.logger.Error("admin console mfa", "error", err)
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	h.writeSignedIn(w, r, token, a)
}

// Logout handles POST /api/v1/admin/auth/logout.
// @Summary Admin console logout
// @Description Ends the caller's console session and clears the admin cookies. No other session is touched.
// @Tags Admin Auth
// @Success 204 "No Content"
// @Failure 503 {object} apierror.Error "The session was not ended; the cookies stay"
// @Router /admin/auth/logout [post]
func (h *AdminConsoleHandler) Logout(w http.ResponseWriter, r *http.Request) {
	session := ""
	if c, err := r.Cookie(middleware.AdminSessionCookie); err == nil {
		session = c.Value
	}
	if err := h.svc.Logout(r.Context(), session, clientInfo(r)); err != nil {
		h.logger.Error("admin console logout failed", "error", err)
		apierror.ServiceUnavailable("The session was not ended. Try again.").WriteJSON(w)
		return
	}
	h.clearCookie(w, middleware.AdminSessionCookie, adminAPIPath, true)
	h.clearCSRFCookies(w)
	h.clearCookie(w, middleware.AdminMFACookie, adminAuthPath, true)
	w.WriteHeader(http.StatusNoContent)
}

// AdminElevateRequest elevates the console session for a while.
type AdminElevateRequest struct {
	// Role is a platform role key, or ops_admin / super_admin; never
	// above what the administrator holds.
	Role string `json:"role"`
	// Minutes is 15 to 60.
	Minutes int `json:"minutes"`
	// Reason (10 to 500 characters) is kept in the audit log.
	Reason string `json:"reason"`
	// Confirm also confirms one action with this unlock, so no second code is
	// asked for it: once, within one minute, for that target only.
	Confirm *AdminElevateConfirm `json:"confirm,omitempty"`
}

// AdminElevateConfirm names the action an unlock also confirms.
type AdminElevateConfirm struct {
	// Action is organization.suspend, organization.unsuspend,
	// organization.owner_create, organization.owner_setup_link,
	// platform_user.reset_link, platform_user.mark_verified or settings.email.
	Action string `json:"action"`
	// Target is the organization or user id, or "settings" for settings.email.
	Target string `json:"target"`
	// Nonce is a random value of 32 to 128 hex characters the caller holds.
	// The confirmed request must send it in X-Admin-Confirm.
	Nonce string `json:"nonce"`
}

// AdminElevateResponse says until when the session acts as the role.
type AdminElevateResponse struct {
	Role          string    `json:"role"`
	ElevatedUntil time.Time `json:"elevated_until"`
}

// Elevate handles POST /api/v1/admin/auth/elevate.
// @Summary Elevate the console session for a while
// @Description Administrators act as read-only until they elevate: a role no higher than their own (ops_admin or super_admin), for 15 to 60 minutes, with a reason; the route takes step-up. An optional confirm also confirms one listed action on one target, once, for one minute, for the request that sends the same nonce in X-Admin-Confirm; the requested role must hold its permission. Audited at high severity.
// @Tags Admin Auth
// @Accept json
// @Produce json
// @Param request body AdminElevateRequest true "Elevation"
// @Success 200 {object} AdminElevateResponse
// @Failure 400 {object} apierror.Error "Bad role, duration or reason, or a confirm the server does not accept (nothing is granted)"
// @Failure 503 {object} apierror.Error "AUDIT_UNAVAILABLE: the elevation audit row could not be written, so nothing was granted"
// @Router /admin/auth/elevate [post]
func (h *AdminConsoleHandler) Elevate(w http.ResponseWriter, r *http.Request) {
	actor := middleware.MustGetAdminUser(r.Context())
	var req AdminElevateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	until, err := h.svc.Elevate(r.Context(), actor, middleware.GetAdminSession(r.Context()), req.Role,
		time.Duration(req.Minutes)*time.Minute, req.Reason, admin.StepUpConfirmationFrom(r.Context()), clientInfo(r))
	if err != nil {
		switch {
		case errors.Is(err, adminconsole.ErrElevationRole), errors.Is(err, adminconsole.ErrElevationDuration), errors.Is(err, adminconsole.ErrElevationReason), errors.Is(err, adminconsole.ErrElevationConfirm):
			apierror.BadRequest(strings.TrimPrefix(err.Error(), "validation error: ")).WriteJSON(w)
		case errors.Is(err, admin.ErrSessionNotFound):
			apierror.Unauthorized("console session required").WriteJSON(w)
		case errors.Is(err, adminconsole.ErrAuditUnavailable):
			apierror.New(http.StatusServiceUnavailable, middleware.CodeAuditUnavailable,
				"The administrators' audit log cannot be written; the elevation was not granted.").WriteJSON(w)
		default:
			h.logger.Error("admin console elevate", "error", err)
			apierror.InternalError(err).WriteJSON(w)
		}
		return
	}
	writeJSON(w, http.StatusOK, AdminElevateResponse{Role: req.Role, ElevatedUntil: until})
}

// EndElevation handles DELETE /api/v1/admin/auth/elevate.
// @Summary End the console session's elevation
// @Description The session acts as read-only again at once.
// @Tags Admin Auth
// @Success 204 "No Content"
// @Router /admin/auth/elevate [delete]
func (h *AdminConsoleHandler) EndElevation(w http.ResponseWriter, r *http.Request) {
	actor := middleware.MustGetAdminUser(r.Context())
	if err := h.svc.EndElevation(r.Context(), actor, middleware.GetAdminSession(r.Context()), clientInfo(r)); err != nil {
		if errors.Is(err, admin.ErrSessionNotFound) {
			apierror.Unauthorized("console session required").WriteJSON(w)
			return
		}
		h.logger.Error("admin console end elevation", "error", err)
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ResetCredentials handles POST /api/v1/admin/users/{id}/reset-credentials
// (super admin): removes another administrator's second factor and ends their
// console sessions, for a lost authenticator.
// @Summary Reset another administrator's two-step verification
// @Description Super admin only, with another super admin's approval (428 SECOND_APPROVAL_REQUIRED). Removes the target administrator's TOTP second factor and ends their console sessions (lost authenticator); they enroll again the next time they open the console. An optional reason is kept in the audit record.
// @Tags Admin Users
// @Accept json
// @Param id path string true "Admin user ID"
// @Param request body AdminActionReasonRequest false "Reason (optional)"
// @Success 204 "No Content"
// @Failure 400 {object} apierror.Error "Bad Request"
// @Failure 403 {object} apierror.Error "Forbidden"
// @Failure 404 {object} apierror.Error "Not Found"
// @Failure 428 {object} apierror.Error "Another platform owner must approve this change first"
// @Security BearerAuth
// @Router /admin/users/{id}/reset-credentials [post]
func (h *AdminConsoleHandler) ResetCredentials(w http.ResponseWriter, r *http.Request) {
	actor := middleware.MustGetAdminUser(r.Context())
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.BadRequest("invalid admin id").WriteJSON(w)
		return
	}
	if id == actor.ID() {
		apierror.BadRequest("use the password endpoint to change your own credentials").WriteJSON(w)
		return
	}
	reason, ok := readAdminActionReason(w, r)
	if !ok {
		return
	}
	// Removing another administrator's second factor lets the next sign-in
	// as them enroll a new one: a second super admin approves, so one
	// session cannot take over another approver.
	grant, ok := requireSecondApprovalWithReason(w, r, h.approvals, actor, admin.ApprovalResetCredentials, "admin:"+id.String(), reason, h.logger)
	if !ok {
		return
	}
	if err := h.svc.ResetCredentials(r.Context(), actor, id, reason, clientInfo(r)); err != nil {
		releaseSecondApproval(r, h.approvals, actor, grant)
		if admin.IsAdminNotFound(err) {
			apierror.NotFound("admin user").WriteJSON(w)
			return
		}
		h.logger.Error("admin console reset credentials", "error", err)
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// issueSessionCookies sets the verified console session and CSRF cookies,
// clears the pending-MFA cookie, and returns the CSRF token for the response
// body.
func (h *AdminConsoleHandler) issueSessionCookies(w http.ResponseWriter, token string) (string, error) {
	// Bound to the session (middleware.AdminCSRFToken); the cookie copy is
	// what the console's web proxy double-submits, the API checks the binding.
	csrf := middleware.AdminCSRFToken(token)
	maxAge := int(admin.SessionTTL.Seconds())
	h.clearCookie(w, middleware.AdminMFACookie, adminAuthPath, true)
	setSetupTokenCookie(w, adminMFASetupCookie, "", 0, h.cookieSecure)
	h.setCookie(w, middleware.AdminSessionCookie, token, adminAPIPath, maxAge, true)
	h.setCookie(w, middleware.AdminCSRFCookie, csrf, adminAPIPath, maxAge, true)
	// The older readable copy at "/", from before the console's cookies were
	// scoped: never left behind for tenant pages to read.
	h.clearCookie(w, middleware.AdminCSRFCookie, "/", false)
	return csrf, nil
}

// clearCSRFCookies removes the console's CSRF cookie, and the older one at "/".
func (h *AdminConsoleHandler) clearCSRFCookies(w http.ResponseWriter) {
	h.clearCookie(w, middleware.AdminCSRFCookie, adminAPIPath, true)
	h.clearCookie(w, middleware.AdminCSRFCookie, "/", false)
}
