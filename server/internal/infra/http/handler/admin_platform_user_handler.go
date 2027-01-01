package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/platformuser"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformauthz"
	"github.com/openctemio/openctem/server/pkg/domain/refusedsignin"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/passwordlink"
)

// A search needs at least this many characters (an id or part of an email or
// name); without one, the list browses by state.
const platformUserSearchMin = 3

// Support action reason length bounds (kept in the admin audit row).
const (
	platformUserReasonMin = 10
	platformUserReasonMax = 500
)

// adminIsSuper reports whether the console caller may see platform
// administrators' own accounts in the directory: it reads the administrator
// roster (platform.admins.read).
func adminIsSuper(r *http.Request) bool {
	return middleware.GetAdminUser(r.Context()).Can(platformauthz.AdminsRead)
}

// PlatformUserDirectoryReader reads the cross-organization user directory.
type PlatformUserDirectoryReader interface {
	List(ctx context.Context, f postgres.PlatformUserFilter, limit, offset int) ([]postgres.PlatformUserSummary, int, map[string]int, error)
	Get(ctx context.Context, id shared.ID) (*postgres.PlatformUserDetail, error)
	// ByAddress returns the account of a whole address, or shared.ErrNotFound.
	ByAddress(ctx context.Context, address string) (*postgres.PlatformUserSummary, error)
}

// AdminPlatformUserHandler serves Console > Users (RFC-022): find
// an account across organizations and run a support action on it.
type AdminPlatformUserHandler struct {
	dir     PlatformUserDirectoryReader
	actions *platformuser.Service
	audit   admin.AuditLogRepository
	// approvals is the four-eyes gate of the two-factor reset.
	approvals approvalGate
	// emailDelivery reports whether the server can send email: the console
	// offers copied links only when it cannot.
	emailDelivery func() bool
	// linkBase is the web app's base URL, for the links an administrator
	// copies.
	linkBase string
	// refused reads the record of refused sign-ins (nil: not available).
	refused RefusedSignInReader
	logger  *logger.Logger
}

// WithApprovals wires the second-approval gate of the two-factor reset.
func (h *AdminPlatformUserHandler) WithApprovals(g approvalGate) *AdminPlatformUserHandler {
	h.approvals = g
	return h
}

// WithEmailDelivery says whether the server can send email.
func (h *AdminPlatformUserHandler) WithEmailDelivery(f func() bool) *AdminPlatformUserHandler {
	h.emailDelivery = f
	return h
}

// WithLinkBase sets the web app base URL used to build copied links.
func (h *AdminPlatformUserHandler) WithLinkBase(base string) *AdminPlatformUserHandler {
	h.linkBase = strings.TrimSuffix(base, "/")
	return h
}

// WithAudit records every list view in the admin audit log (who browsed
// which accounts).
func (h *AdminPlatformUserHandler) WithAudit(a admin.AuditLogRepository) *AdminPlatformUserHandler {
	h.audit = a
	return h
}

// NewAdminPlatformUserHandler creates the handler.
func NewAdminPlatformUserHandler(dir PlatformUserDirectoryReader, actions *platformuser.Service, log *logger.Logger) *AdminPlatformUserHandler {
	return &AdminPlatformUserHandler{dir: dir, actions: actions, logger: log.With("handler", "admin_platform_user")}
}

// AdminPlatformUserResponse is one account in the console.
type AdminPlatformUserResponse struct {
	ID            string     `json:"id"`
	Email         string     `json:"email"`
	Name          string     `json:"name"`
	Status        string     `json:"status"`
	AuthProvider  string     `json:"auth_provider"`
	EmailVerified bool       `json:"email_verified"`
	Locked        bool       `json:"locked"`
	LockedUntil   *time.Time `json:"locked_until,omitempty"`
	// FailedLogins are the failures that still count towards a lock.
	FailedLogins int `json:"failed_logins"`
	// Places (a browser, a network, the code step, own checks) paused on their
	// own, and when the last of them opens again.
	PausedPlaces int        `json:"paused_places"`
	PausedUntil  *time.Time `json:"paused_until,omitempty"`
	// The last counted failure; a try during a lock is not counted. The
	// reason is wrong_password or wrong_code, absent when neither fits.
	LastFailedLoginAt     *time.Time `json:"last_failed_login_at,omitempty"`
	LastFailedLoginReason string     `json:"last_failed_login_reason,omitempty"`
	LastLoginAt           *time.Time `json:"last_login_at,omitempty"`
	CreatedAt             time.Time  `json:"created_at"`
	Memberships           int        `json:"memberships"`
	MFAEnabled            bool       `json:"mfa_enabled"`
	IsPlatformAdmin       bool       `json:"is_platform_admin"`
	Erased                bool       `json:"erased"`
	// Blocked platform-wide by an administrator: no sign-in, no API key, no
	// MCP token in any organization.
	Blocked       bool       `json:"blocked"`
	BlockedAt     *time.Time `json:"blocked_at,omitempty"`
	BlockedReason string     `json:"blocked_reason,omitempty"`
}

// AdminPlatformUserListItem is one account in the Users list: the least
// personal data that tells accounts apart and says what state they are in.
// The name, failed sign-ins, block reason, memberships and sessions are on
// the account's own page, whose viewing is audited.
type AdminPlatformUserListItem struct {
	ID              string     `json:"id"`
	Email           string     `json:"email"`
	Status          string     `json:"status"`
	AuthProvider    string     `json:"auth_provider"`
	EmailVerified   bool       `json:"email_verified"`
	Locked          bool       `json:"locked"`
	Blocked         bool       `json:"blocked"`
	LastLoginAt     *time.Time `json:"last_login_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	Memberships     int        `json:"memberships"`
	MFAEnabled      bool       `json:"mfa_enabled"`
	IsPlatformAdmin bool       `json:"is_platform_admin"`
	Erased          bool       `json:"erased"`
}

// AdminPlatformUserListResponse is a page of accounts, with the count of
// each state under the search (the list's tabs).
type AdminPlatformUserListResponse struct {
	Data       []AdminPlatformUserListItem `json:"data"`
	Total      int                         `json:"total"`
	Page       int                         `json:"page"`
	PerPage    int                         `json:"per_page"`
	TotalPages int                         `json:"total_pages"`
	Counts     map[string]int              `json:"counts"`
	// SignIn is why the address cannot sign in, when the search is one whole
	// email address.
	SignIn *AdminSignInAnswer `json:"sign_in,omitempty"`
}

func toPlatformUserListItem(s postgres.PlatformUserSummary, now time.Time) AdminPlatformUserListItem {
	return AdminPlatformUserListItem{
		ID: s.ID, Email: s.Email, Status: s.Status, AuthProvider: s.AuthProvider, EmailVerified: s.EmailVerified,
		Locked: s.LockedUntil != nil && s.LockedUntil.After(now), Blocked: s.Status == "suspended",
		LastLoginAt: s.LastLoginAt, CreatedAt: s.CreatedAt, Memberships: s.Memberships, MFAEnabled: s.MFAEnabled,
		IsPlatformAdmin: s.IsPlatformAdmin, Erased: s.Erased,
	}
}

// AdminPlatformUserMembership is one organization the account belongs to.
type AdminPlatformUserMembership struct {
	TenantID   string      `json:"tenant_id"`
	TenantName string      `json:"tenant_name"`
	TenantSlug string      `json:"tenant_slug"`
	Role       rolekey.Key `json:"role" swaggertype:"string"`
	Status     string      `json:"status"`
	JoinedAt   time.Time   `json:"joined_at"`
}

// AdminPlatformUserIdentity is one federated identity of the account.
type AdminPlatformUserIdentity struct {
	Issuer     string     `json:"issuer"`
	Subject    string     `json:"subject"`
	TenantID   string     `json:"tenant_id,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// AdminPlatformUserSession is one active session of the account.
type AdminPlatformUserSession struct {
	ID           string    `json:"id"`
	IPAddress    string    `json:"ip_address,omitempty"`
	UserAgent    string    `json:"user_agent,omitempty"`
	AuthMethod   string    `json:"auth_method"`
	CreatedAt    time.Time `json:"created_at"`
	LastActivity time.Time `json:"last_activity_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// AdminPlatformUserDetailResponse is one account with memberships,
// identities and active sessions.
type AdminPlatformUserDetailResponse struct {
	AdminPlatformUserResponse
	// EmailDelivery: the server can send email. False: the console offers a
	// copied reset link and "mark verified" instead of the email actions.
	EmailDelivery bool `json:"email_delivery"`
	// SignIn is why the account cannot sign in, with its refused tries.
	SignIn         *AdminSignInAnswer            `json:"sign_in,omitempty"`
	MembershipList []AdminPlatformUserMembership `json:"membership_list"`
	Identities     []AdminPlatformUserIdentity   `json:"identities"`
	Sessions       []AdminPlatformUserSession    `json:"sessions"`
}

// AdminPlatformUserActionRequest is the body of a support action.
type AdminPlatformUserActionRequest struct {
	// Reason is why the administrator acts (10 to 500 characters); it is
	// kept in the admin audit row.
	Reason string `json:"reason"`
}

func toPlatformUserResponse(s postgres.PlatformUserSummary, now time.Time) AdminPlatformUserResponse {
	return AdminPlatformUserResponse{
		ID: s.ID, Email: s.Email, Name: s.Name, Status: s.Status, AuthProvider: s.AuthProvider,
		EmailVerified: s.EmailVerified, Locked: s.LockedUntil != nil && s.LockedUntil.After(now),
		LockedUntil: s.LockedUntil, FailedLogins: s.FailedLogins,
		PausedPlaces: s.PausedPlaces, PausedUntil: s.PausedUntil,
		LastFailedLoginAt: s.LastFailedLoginAt, LastFailedLoginReason: s.LastFailedLoginReason, LastLoginAt: s.LastLoginAt,
		CreatedAt: s.CreatedAt, Memberships: s.Memberships, MFAEnabled: s.MFAEnabled,
		IsPlatformAdmin: s.IsPlatformAdmin, Erased: s.Erased,
		Blocked: s.Status == "suspended", BlockedAt: s.BlockedAt, BlockedReason: s.BlockedReason,
	}
}

// List handles GET /api/v1/admin/platform-users.
//
// @Summary      Browse and find accounts across organizations (platform admin)
// @Description  Accounts newest first, filtered by state (all, active, unverified, locked, blocked, mfa_off, platform_admins) and optionally by q: part of an email or name (at least 3 characters) or a whole id. Returns the count of each state under the search and, when q is one whole email address, why that address cannot sign in (sign_in). Account-level facts only (no name in the list, no organization data). ops_admin or super_admin; every view is audited.
// @Tags         Admin
// @Produce      json
// @Param        q         query  string  false  "Email, name or id (3+ characters)"
// @Param        state     query  string  false  "all (default), active, unverified, locked, blocked, mfa_off, platform_admins"
// @Param        page      query  int     false  "Page"
// @Param        per_page  query  int     false  "Page size (max 100)"
// @Success      200  {object}  AdminPlatformUserListResponse
// @Failure      400  {object}  apierror.Error
// @Router       /admin/platform-users [get]
func (h *AdminPlatformUserHandler) List(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q != "" && (len([]rune(q)) < platformUserSearchMin || len(q) > 254) {
		apierror.BadRequest("Search with at least 3 characters of an email, a name or an id").WriteJSON(w)
		return
	}
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	if state == "" {
		state = postgres.PlatformUserStateAll
	}
	if !postgres.ValidPlatformUserState(state) {
		apierror.BadRequest("Unknown state: use all, active, unverified, locked, blocked, mfa_off or platform_admins").WriteJSON(w)
		return
	}
	paging, ok := listPage(w, r, 25)
	if !ok {
		return
	}
	rows, total, counts, err := h.dir.List(r.Context(), postgres.PlatformUserFilter{Q: q, State: state, HideAdminLinked: !adminIsSuper(r)},
		paging.PerPage, (paging.Page-1)*paging.PerPage)
	if err != nil {
		h.logger.Error("list platform users", "error", err)
		apierror.InternalServerError("could not list accounts").WriteJSON(w)
		return
	}
	h.auditList(r, state, q, paging.Page, len(rows))
	now := time.Now()
	resp := AdminPlatformUserListResponse{
		Data: make([]AdminPlatformUserListItem, 0, len(rows)), Total: total, Counts: counts,
		Page: paging.Page, PerPage: paging.PerPage, TotalPages: (total + paging.PerPage - 1) / paging.PerPage,
	}
	for _, s := range rows {
		resp.Data = append(resp.Data, toPlatformUserListItem(s, now))
	}
	if address, whole := refusedsignin.WholeAddress(q); whole {
		resp.SignIn, err = h.signInByAddress(r, address, now)
		if err != nil {
			h.logger.Error("find the account of an address", "error", logger.SanitizeError(err))
			apierror.InternalServerError("could not list accounts").WriteJSON(w)
			return
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// auditList records who looked at which slice of the directory.
func (h *AdminPlatformUserHandler) auditList(r *http.Request, state, q string, page, shown int) {
	actor := middleware.GetAdminUser(r.Context())
	if h.audit == nil || actor == nil {
		return
	}
	entry := admin.NewAuditLogBuilder(actor, "platform_user.list").
		Resource("user", nil, "").
		Context(middleware.ClientIP(r), r.UserAgent()).
		Request(r.Method, r.URL.Path, map[string]any{"state": state, "q": q, "page": page, "shown": shown}).
		Response(http.StatusOK).
		Build()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	if err := h.audit.Create(ctx, entry); err != nil {
		h.logger.Error("write admin audit for a user list view", "error", err)
	}
}

func platformUserID(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	id, err := shared.IDFromString(chi.URLParam(r, "user_id"))
	if err != nil {
		apierror.BadRequest("invalid user id").WriteJSON(w)
		return shared.ID{}, false
	}
	return id, true
}

// Get handles GET /api/v1/admin/platform-users/{user_id}.
//
// @Summary      One account across organizations (platform admin)
// @Description  The account, the organizations it belongs to, its federated identities, its active sessions and why it cannot sign in (sign_in). ops_admin and above; audited. An account linked to a platform administrator is 404 below super_admin.
// @Tags         Admin
// @Produce      json
// @Param        user_id path  string  true  "User ID"
// @Success      200  {object}  AdminPlatformUserDetailResponse
// @Failure      404  {object}  apierror.Error
// @Router       /admin/platform-users/{user_id} [get]
func (h *AdminPlatformUserHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, ok := platformUserID(w, r)
	if !ok {
		return
	}
	d, err := h.dir.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			apierror.NotFound("user").WriteJSON(w)
			return
		}
		h.logger.Error("get platform user", "error", err)
		apierror.InternalServerError("could not read the account").WriteJSON(w)
		return
	}
	// An account linked to a platform administrator is on the super admins'
	// roster, not in this directory: below super admin it does not exist.
	if d.IsPlatformAdmin && !adminIsSuper(r) {
		apierror.NotFound("user").WriteJSON(w)
		return
	}
	now := time.Now()
	resp := AdminPlatformUserDetailResponse{
		EmailDelivery:             h.emailDelivery != nil && h.emailDelivery(),
		SignIn:                    h.signInAnswer(r.Context(), d.Email, &d.PlatformUserSummary, now),
		AdminPlatformUserResponse: toPlatformUserResponse(d.PlatformUserSummary, now),
		MembershipList:            make([]AdminPlatformUserMembership, 0, len(d.Memberships)),
		Identities:                make([]AdminPlatformUserIdentity, 0, len(d.Identities)),
		Sessions:                  make([]AdminPlatformUserSession, 0, len(d.Sessions)),
	}
	for _, m := range d.Memberships {
		resp.MembershipList = append(resp.MembershipList, AdminPlatformUserMembership{
			TenantID: m.TenantID, TenantName: m.TenantName, TenantSlug: m.TenantSlug,
			Role: rolekey.Key(m.Role), Status: m.Status, JoinedAt: m.JoinedAt,
		})
	}
	for _, i := range d.Identities {
		resp.Identities = append(resp.Identities, AdminPlatformUserIdentity(i))
	}
	for _, s := range d.Sessions {
		resp.Sessions = append(resp.Sessions, AdminPlatformUserSession(s))
	}
	writeJSON(w, http.StatusOK, resp)
}

// readActionReason reads and checks the reason of a support action.
func readActionReason(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req AdminPlatformUserActionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return "", false
	}
	if n := len([]rune(strings.TrimSpace(req.Reason))); n < platformUserReasonMin || n > platformUserReasonMax {
		apierror.BadRequest("Give a reason (10 to 500 characters); it is kept in the audit log.").WriteJSON(w)
		return "", false
	}
	return strings.TrimSpace(req.Reason), true
}

// writeActionError answers a failed support action.
func (h *AdminPlatformUserHandler) writeActionError(w http.ResponseWriter, err error, done string) {
	switch {
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("user").WriteJSON(w)
	case errors.Is(err, platformuser.ErrEmailUnavailable):
		apierror.New(http.StatusConflict, "EMAIL_UNAVAILABLE", "No email can be sent from this installation; configure SMTP first.").WriteJSON(w)
	case errors.Is(err, platformuser.ErrEmailAvailable):
		apierror.New(http.StatusConflict, "EMAIL_AVAILABLE", "This installation can send email: use the email action instead.").WriteJSON(w)
	case errors.Is(err, shared.ErrConflict):
		msg := err.Error()
		if i := strings.Index(msg, ": "); i != -1 {
			msg = msg[i+2:]
		}
		apierror.Conflict(strings.ToUpper(msg[:1]) + msg[1:] + ".").WriteJSON(w)
	default:
		// err can carry a token-adjacent detail from a lower layer: log the
		// action name and error only, never request or response bodies.
		h.logger.Error("platform user action", "action", done, "error", logger.SanitizeError(err))
		apierror.InternalServerError("the action failed").WriteJSON(w)
	}
}

// action runs one support action after checking the reason.
func (h *AdminPlatformUserHandler) action(w http.ResponseWriter, r *http.Request, run func(context.Context, shared.ID) error, done string) {
	id, ok := platformUserID(w, r)
	if !ok {
		return
	}
	if _, ok := readActionReason(w, r); !ok {
		return
	}
	if h.actions == nil {
		apierror.ServiceUnavailable("Account actions are not available").WriteJSON(w)
		return
	}
	if err := run(r.Context(), id); err != nil {
		h.writeActionError(w, err, done)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": done})
}

// RevokeSessions handles POST /api/v1/admin/platform-users/{user_id}/revoke-sessions.
//
// @Summary      Sign an account out everywhere (platform admin)
// @Description  Ends every session of the account, in every organization. ops_admin+, reason required, audited. Refused for platform administrator and erased accounts.
// @Tags         Admin
// @Accept       json
// @Produce      json
// @Param        user_id  path  string                          true  "User ID"
// @Param        request  body  AdminPlatformUserActionRequest  true  "Reason"
// @Success      200  {object}  map[string]string
// @Router       /admin/platform-users/{user_id}/revoke-sessions [post]
func (h *AdminPlatformUserHandler) RevokeSessions(w http.ResponseWriter, r *http.Request) {
	h.action(w, r, h.actions.RevokeSessions, "sessions_revoked")
}

// Unlock handles POST /api/v1/admin/platform-users/{user_id}/unlock.
//
// @Summary      Unlock an account (platform admin)
// @Description  Clears a lockout from failed sign-ins. ops_admin+, reason required, audited.
// @Tags         Admin
// @Accept       json
// @Produce      json
// @Param        user_id  path  string                          true  "User ID"
// @Param        request  body  AdminPlatformUserActionRequest  true  "Reason"
// @Success      200  {object}  map[string]string
// @Router       /admin/platform-users/{user_id}/unlock [post]
func (h *AdminPlatformUserHandler) Unlock(w http.ResponseWriter, r *http.Request) {
	h.action(w, r, h.actions.Unlock, "unlocked")
}

// SendPasswordReset handles POST /api/v1/admin/platform-users/{user_id}/password-reset.
//
// @Summary      Email an account a password reset link (platform admin)
// @Description  The forgot-password link, sent to the account's own mailbox; never returned. Accounts with a password only. ops_admin+, reason required, audited.
// @Tags         Admin
// @Accept       json
// @Produce      json
// @Param        user_id  path  string                          true  "User ID"
// @Param        request  body  AdminPlatformUserActionRequest  true  "Reason"
// @Success      200  {object}  map[string]string
// @Router       /admin/platform-users/{user_id}/password-reset [post]
func (h *AdminPlatformUserHandler) SendPasswordReset(w http.ResponseWriter, r *http.Request) {
	h.action(w, r, h.actions.SendPasswordReset, "password_reset_sent")
}

// ResendVerification handles POST /api/v1/admin/platform-users/{user_id}/verification-emails.
//
// @Summary      Resend email verification (platform admin)
// @Description  A fresh verification link to an unverified account's own mailbox; the previous one stops working. ops_admin+, reason required, audited.
// @Tags         Admin
// @Accept       json
// @Produce      json
// @Param        user_id  path  string                          true  "User ID"
// @Param        request  body  AdminPlatformUserActionRequest  true  "Reason"
// @Success      200  {object}  map[string]string
// @Router       /admin/platform-users/{user_id}/verification-emails [post]
func (h *AdminPlatformUserHandler) ResendVerification(w http.ResponseWriter, r *http.Request) {
	h.action(w, r, h.actions.ResendVerification, "verification_sent")
}

// AdminPlatformUserResetLinkResponse is a password reset link for an
// administrator to hand over. Shown once.
type AdminPlatformUserResetLinkResponse struct {
	// Link is the reset link; a bearer secret, valid for one hour.
	Link      string    `json:"link"`
	ExpiresAt time.Time `json:"expires_at"`
}

// IssueResetLink handles POST /api/v1/admin/platform-users/{user_id}/reset-link.
//
// @Summary      Copy a password reset link (platform admin)
// @Description  For an installation that cannot send email: issues a one-hour reset link for a local account and returns it once; the previous reset link stops working. The link is a bearer secret (shown once, never logged, never cached): hand it to the account's owner over a channel you trust. Following it does not bypass the account's two-factor authentication. 409 EMAIL_AVAILABLE when email works (use the email action), and 409 for 7 days after email was turned off. super_admin, fresh step-up, reason required, audited.
// @Tags         Admin
// @Accept       json
// @Produce      json
// @Param        user_id  path  string                          true  "User ID"
// @Param        request  body  AdminPlatformUserActionRequest  true  "Reason"
// @Success      200  {object}  AdminPlatformUserResetLinkResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /admin/platform-users/{user_id}/reset-link [post]
func (h *AdminPlatformUserHandler) IssueResetLink(w http.ResponseWriter, r *http.Request) {
	id, ok := platformUserID(w, r)
	if !ok {
		return
	}
	if _, ok := readActionReason(w, r); !ok {
		return
	}
	if h.actions == nil || h.linkBase == "" {
		apierror.ServiceUnavailable("Reset links are not available").WriteJSON(w)
		return
	}
	token, email, expires, err := h.actions.IssueResetLink(r.Context(), id)
	if err != nil {
		h.writeActionError(w, err, "reset_link")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, AdminPlatformUserResetLinkResponse{
		Link:      passwordlink.Reset(h.linkBase, token, email),
		ExpiresAt: expires,
	})
}

// AdminPlatformUserSetupCodeRequest names the organization the owner is
// setting up two-factor authentication for.
type AdminPlatformUserSetupCodeRequest struct {
	TenantID string `json:"tenant_id"`
	Reason   string `json:"reason"`
}

// AdminPlatformUserSetupCodeResponse carries the code, shown once.
type AdminPlatformUserSetupCodeResponse struct {
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// IssueSetupCode handles POST /api/v1/admin/platform-users/{user_id}/setup-code.
//
// @Summary      Give an owner a two-factor setup code (platform admin)
// @Description  For an owner who signs in only through the company's identity provider and cannot use an emailed code. Returns a code, once, that works once within 1 hour in the owner's own session in that organization; alone it does nothing. Make sure who is asking before you hand it over. 409 for an account that has a password, or is not an active owner there. super_admin, fresh step-up, reason required, audited.
// @Tags         Admin
// @Accept       json
// @Produce      json
// @Param        user_id  path  string                             true  "User ID"
// @Param        request  body  AdminPlatformUserSetupCodeRequest  true  "Organization and reason"
// @Success      200  {object}  AdminPlatformUserSetupCodeResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /admin/platform-users/{user_id}/setup-code [post]
func (h *AdminPlatformUserHandler) IssueSetupCode(w http.ResponseWriter, r *http.Request) {
	id, ok := platformUserID(w, r)
	if !ok {
		return
	}
	var req AdminPlatformUserSetupCodeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if n := len([]rune(strings.TrimSpace(req.Reason))); n < platformUserReasonMin || n > platformUserReasonMax {
		apierror.BadRequest("Give a reason (10 to 500 characters); it is kept in the audit log.").WriteJSON(w)
		return
	}
	tenantID, err := shared.IDFromString(req.TenantID)
	if err != nil {
		apierror.BadRequest("tenant_id is required").WriteJSON(w)
		return
	}
	actor := middleware.GetAdminUser(r.Context())
	if actor == nil || h.actions == nil {
		apierror.ServiceUnavailable("Setup codes are not available").WriteJSON(w)
		return
	}
	// The entry is the organization's: it says that the platform acted, in the
	// form its log hides.
	code, expires, err := h.actions.IssueSetupCode(r.Context(), adminAuditContext(r, tenantID.String()), actor.ID(), id, tenantID)
	if err != nil {
		h.writeActionError(w, err, "setup_code")
		return
	}
	writeNoStoreJSON(w, http.StatusOK, AdminPlatformUserSetupCodeResponse{Code: code, ExpiresAt: expires})
}

// MarkVerified handles POST /api/v1/admin/platform-users/{user_id}/mark-verified.
//
// @Summary      Mark an account's email verified (platform admin)
// @Description  For an installation that cannot send the verification link: marks an unverified local account's email verified. 409 EMAIL_AVAILABLE when email works (the person verifies by link). super_admin, fresh step-up, reason required, audited.
// @Tags         Admin
// @Accept       json
// @Produce      json
// @Param        user_id  path  string                          true  "User ID"
// @Param        request  body  AdminPlatformUserActionRequest  true  "Reason"
// @Success      200  {object}  map[string]string
// @Failure      409  {object}  apierror.Error
// @Router       /admin/platform-users/{user_id}/mark-verified [post]
func (h *AdminPlatformUserHandler) MarkVerified(w http.ResponseWriter, r *http.Request) {
	h.action(w, r, h.actions.MarkVerified, "verified")
}

// ResetMFA handles POST /api/v1/admin/platform-users/{user_id}/mfa/reset.
//
// @Summary      Reset an account's two-factor authentication (platform admin)
// @Description  Turns off the account's second factor and recovery codes and signs it out everywhere; the next sign-in is by password and enrolls again where an organization requires it. For a person who lost their device and codes and has no organization administrator above them. super_admin, fresh step-up, reason required, and a second super admin must approve first (428 SECOND_APPROVAL_REQUIRED, action user.reset_mfa, target user:{id}). Platform administrator accounts are refused. Audited; the account's owner is told by email when email works.
// @Tags         Admin
// @Accept       json
// @Produce      json
// @Param        user_id  path  string                          true  "User ID"
// @Param        request  body  AdminPlatformUserActionRequest  true  "Reason"
// @Success      200  {object}  map[string]string
// @Failure      409  {object}  apierror.Error
// @Failure      428  {object}  apierror.Error "SECOND_APPROVAL_REQUIRED"
// @Router       /admin/platform-users/{user_id}/mfa/reset [post]
func (h *AdminPlatformUserHandler) ResetMFA(w http.ResponseWriter, r *http.Request) {
	id, ok := platformUserID(w, r)
	if !ok {
		return
	}
	if _, ok := readActionReason(w, r); !ok {
		return
	}
	if h.actions == nil {
		apierror.ServiceUnavailable("Account actions are not available").WriteJSON(w)
		return
	}
	actor := middleware.GetAdminUser(r.Context())
	if actor == nil {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}
	// A second super admin approved this exact account; checked before
	// anything changes, handed back when nothing did.
	grant, ok := requireSecondApproval(w, r, h.approvals, actor, admin.ApprovalUserMFAReset, "user:"+id.String(), h.logger)
	if !ok {
		return
	}
	if err := h.actions.ResetMFA(r.Context(), id, middleware.ClientIP(r)); err != nil {
		releaseSecondApproval(r, h.approvals, actor, grant)
		h.writeActionError(w, err, "mfa_reset")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "mfa_reset"})
}
