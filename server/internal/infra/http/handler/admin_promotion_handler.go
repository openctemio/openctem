package handler

// Promoting an existing account to platform administrator
// (docs/architecture/admin-promotion.md): the console side (a super admin
// asks, lists, withdraws) and the account side on the main site (the banner,
// accept with a fresh code, decline).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Error codes the console and the main site act on.
const (
	// CodeEmailHasAccount: a new dedicated administrator was refused because
	// the address has an account; the console offers promotion instead.
	CodeEmailHasAccount apierror.Code = "EMAIL_HAS_ACCOUNT"
	// CodeAccountCodeRequired: a promoted administrator's first console
	// enrolment also needs a code from the account's own authenticator.
	CodeAccountCodeRequired apierror.Code = "ACCOUNT_CODE_REQUIRED"
	// CodePromotionNotAllowed: the account cannot be promoted (the message
	// says why and what to do).
	CodePromotionNotAllowed apierror.Code = "PROMOTION_NOT_ALLOWED"
	// CodeInvalidAccountCode: the code from the account's authenticator was
	// wrong or already used.
	CodeInvalidAccountCode apierror.Code = "INVALID_CODE"
)

// AdminPromotionRequest asks an existing account to become an administrator.
type AdminPromotionRequest struct {
	Email string `json:"email"`
	Role  string `json:"role"`
	// Reason (required, at most 1000 characters after trimming) is kept in
	// the audit record and in the four-eyes gate's record.
	Reason string `json:"reason"`
	// BreakGlass is always refused: an emergency access account is a new,
	// dedicated local account.
	BreakGlass bool `json:"break_glass,omitempty"`
}

// AdminPromotionResponse is one promotion waiting for its account.
type AdminPromotionResponse struct {
	ID               string    `json:"id"`
	Email            string    `json:"email"`
	Role             string    `json:"role"`
	Reason           string    `json:"reason"`
	RequestedByEmail string    `json:"requested_by_email,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
}

// AdminPromotionListResponse lists the waiting promotions.
type AdminPromotionListResponse struct {
	Data []AdminPromotionResponse `json:"data"`
}

func toAdminPromotionResponse(p *admin.Promotion) AdminPromotionResponse {
	return AdminPromotionResponse{
		ID: p.ID.String(), Email: p.Email, Role: string(p.Role), Reason: p.Reason,
		RequestedByEmail: p.RequestedByEmail, CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt,
	}
}

// writePromotionError maps the promotion refusals to plain answers.
func writePromotionError(w http.ResponseWriter, log *logger.Logger, err error) {
	switch {
	case errors.Is(err, admin.ErrPromotionNoAccount),
		errors.Is(err, admin.ErrPromotionAccountInactive),
		errors.Is(err, admin.ErrPromotionEmailUnverified),
		errors.Is(err, admin.ErrPromotionNeedsTwoStep),
		errors.Is(err, admin.ErrPromotionBreakGlass),
		errors.Is(err, admin.ErrPromotionNeedsEmail),
		errors.Is(err, admin.ErrPromotionReasonRequired):
		apierror.New(http.StatusUnprocessableEntity, CodePromotionNotAllowed, promotionMessage(err)).WriteJSON(w)
	case errors.Is(err, admin.ErrPromotionPending):
		apierror.Conflict("This account already has a promotion waiting to be accepted.").WriteJSON(w)
	case errors.Is(err, admin.ErrAdminAlreadyExists), errors.Is(err, admin.ErrUserAlreadyAdmin):
		apierror.Conflict("This person is already a platform administrator").WriteJSON(w)
	case errors.Is(err, admin.ErrPromotionNotFound):
		apierror.NotFound("promotion").WriteJSON(w)
	case errors.Is(err, adminconsole.ErrPromotionEmailFailed):
		apierror.ServiceUnavailable("The email to the account could not be sent, so nothing was changed. Try again.").WriteJSON(w)
	case errors.Is(err, adminconsole.ErrPromotionsUnavailable):
		apierror.ServiceUnavailable("Promoting an existing account is not available on this server.").WriteJSON(w)
	case shared.IsValidation(err):
		apierror.BadRequest(sanitizeLogField(err.Error())).WriteJSON(w)
	default:
		log.Error("admin promotion", "error", sanitizeLogField(err.Error()))
		apierror.InternalError(err).WriteJSON(w)
	}
}

// promotionMessage is the plain sentence of a refusal: what is wrong and
// what to do.
func promotionMessage(err error) string {
	switch {
	case errors.Is(err, admin.ErrPromotionNoAccount):
		return "No account has this email. Create a new administrator instead."
	case errors.Is(err, admin.ErrPromotionAccountInactive):
		return "This account is suspended or cannot sign in."
	case errors.Is(err, admin.ErrPromotionEmailUnverified):
		return "This account has not confirmed its email yet. Ask them to confirm it first."
	case errors.Is(err, admin.ErrPromotionNeedsTwoStep):
		return "This account has no two-step sign-in. Ask them to turn on 2FA in their account first."
	case errors.Is(err, admin.ErrPromotionBreakGlass):
		return "An emergency access account cannot be an existing account. Create a new administrator instead."
	case errors.Is(err, admin.ErrPromotionNeedsEmail):
		return "Promoting an account needs platform email. Set up email, or create a new administrator."
	case errors.Is(err, admin.ErrPromotionReasonRequired):
		return "A reason is required."
	}
	return "This account cannot be promoted."
}

// RequestPromotion handles POST /api/v1/admin/administrators/promotions.
// @Summary Promote an existing account to platform administrator
// @Description Super admin, step-up, reason required. For a person whose only email already has an account. The account must be able to sign in, have a confirmed email and two-step sign-in on; it is emailed a link it accepts with its own sign-in and a fresh two-step code within 72 hours. The link is never returned. A super admin role needs a second super admin's approval first (428 SECOND_APPROVAL_REQUIRED, action admin.promote_super_admin, target user:{id}). Emergency access accounts cannot be promoted. Platform e-mail is required.
// @Tags Admin Users
// @Accept json
// @Produce json
// @Param request body AdminPromotionRequest true "Promotion"
// @Success 201 {object} AdminPromotionResponse
// @Failure 400 {object} apierror.Error
// @Failure 409 {object} apierror.Error "Already an administrator, or a promotion is already waiting"
// @Failure 422 {object} apierror.Error "The account cannot be promoted (PROMOTION_NOT_ALLOWED, the message says why)"
// @Security BearerAuth
// @Router /admin/administrators/promotions [post]
func (h *AdminConsoleHandler) RequestPromotion(w http.ResponseWriter, r *http.Request) {
	actor := middleware.MustGetAdminUser(r.Context())
	var req AdminPromotionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminActionReasonBody)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	reason, ok := adminActionReason(w, req.Reason)
	if !ok {
		return
	}
	in := adminconsole.PromotionInput{Email: req.Email, Role: admin.AdminRole(req.Role), Reason: reason, BreakGlass: req.BreakGlass}
	// Every check first, so no approval is spent on an account that cannot
	// be promoted, and the approval names the account itself.
	acc, err := h.svc.CheckPromotion(r.Context(), in)
	if err != nil {
		writePromotionError(w, h.logger, err)
		return
	}
	var grant *adminapproval.Grant
	if in.Role == admin.AdminRoleSuperAdmin {
		if grant, ok = requireSecondApprovalWithReason(w, r, h.approvals, actor, admin.ApprovalPromoteSuperAdmin,
			"user:"+acc.UserID.String(), reason, h.logger); !ok {
			return
		}
	}
	p, err := h.svc.RequestPromotion(r.Context(), actor, in, clientInfo(r))
	if err != nil {
		releaseSecondApproval(r, h.approvals, actor, grant)
		writePromotionError(w, h.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, toAdminPromotionResponse(p))
}

// ListPromotions handles GET /api/v1/admin/administrators/promotions.
// @Summary Promotions waiting for their account
// @Description Super admin. Expired requests are closed first, and accepted ones become administrators.
// @Tags Admin Users
// @Produce json
// @Success 200 {object} AdminPromotionListResponse
// @Security BearerAuth
// @Router /admin/administrators/promotions [get]
func (h *AdminConsoleHandler) ListPromotions(w http.ResponseWriter, r *http.Request) {
	list, err := h.svc.ListPromotions(r.Context())
	if err != nil {
		writePromotionError(w, h.logger, err)
		return
	}
	resp := AdminPromotionListResponse{Data: make([]AdminPromotionResponse, 0, len(list))}
	for _, p := range list {
		resp.Data = append(resp.Data, toAdminPromotionResponse(p))
	}
	writeJSON(w, http.StatusOK, resp)
}

// CancelPromotion handles DELETE /api/v1/admin/administrators/promotions/{id}.
// @Summary Withdraw a promotion
// @Description Super admin, step-up. The link stops working at once. An optional reason is kept in the audit record.
// @Tags Admin Users
// @Param id path string true "Promotion ID"
// @Success 204 "No Content"
// @Failure 404 {object} apierror.Error
// @Security BearerAuth
// @Router /admin/administrators/promotions/{id} [delete]
func (h *AdminConsoleHandler) CancelPromotion(w http.ResponseWriter, r *http.Request) {
	actor := middleware.MustGetAdminUser(r.Context())
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("promotion").WriteJSON(w)
		return
	}
	reason, ok := readAdminActionReason(w, r)
	if !ok {
		return
	}
	if err := h.svc.CancelPromotion(r.Context(), actor, id, reason, clientInfo(r)); err != nil {
		writePromotionError(w, h.logger, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// =============================================================================
// Account side (main site)
// =============================================================================

// AccountPromotionService is what the main-site routes need.
type AccountPromotionService interface {
	PendingPromotionForUser(ctx context.Context, userID shared.ID) (*admin.Promotion, error)
	AcceptPromotion(ctx context.Context, userID shared.ID, token, code string, client adminconsole.ClientInfo) (*admin.Promotion, error)
	DeclinePromotion(ctx context.Context, userID shared.ID, token string, client adminconsole.ClientInfo) error
}

// AccountPromotionHandler serves /api/v1/me/admin-promotion.
type AccountPromotionHandler struct {
	svc    AccountPromotionService
	logger *logger.Logger
}

// NewAccountPromotionHandler creates the handler.
func NewAccountPromotionHandler(svc AccountPromotionService, log *logger.Logger) *AccountPromotionHandler {
	return &AccountPromotionHandler{svc: svc, logger: log.With("handler", "account_promotion")}
}

// AccountPromotionResponse is the signed-in account's waiting promotion.
type AccountPromotionResponse struct {
	// Pending is null when nothing is waiting.
	Pending *AccountPromotionPending `json:"pending"`
}

// AccountPromotionPending describes the waiting promotion (no token, no
// reason: the e-mail link is the only way to answer it).
type AccountPromotionPending struct {
	Role             string    `json:"role"`
	RequestedByEmail string    `json:"requested_by_email,omitempty"`
	ExpiresAt        time.Time `json:"expires_at"`
}

// AccountPromotionAnswer is the body of accept and decline. The token is the
// one from the e-mailed link; it always travels in the body.
type AccountPromotionAnswer struct {
	Token string `json:"token"`
	// Code is a fresh code from the account's authenticator app (accept only).
	Code string `json:"code,omitempty"`
}

func (h *AccountPromotionHandler) account(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	u := middleware.GetLocalUser(r.Context())
	if u == nil {
		apierror.Unauthorized("User not found").WriteJSON(w)
		return shared.ID{}, false
	}
	return u.ID(), true
}

func accountClient(r *http.Request) adminconsole.ClientInfo {
	return adminconsole.ClientInfo{IP: getClientIP(r), UserAgent: r.UserAgent()}
}

// Get handles GET /api/v1/me/admin-promotion.
// @Summary Whether this account was asked to become a platform administrator
// @Description For the in-app notice. The answer is given on the page the e-mailed link opens.
// @Tags Users
// @Produce json
// @Success 200 {object} AccountPromotionResponse
// @Router /me/admin-promotion [get]
func (h *AccountPromotionHandler) Get(w http.ResponseWriter, r *http.Request) {
	userID, ok := h.account(w, r)
	if !ok {
		return
	}
	resp := AccountPromotionResponse{}
	p, err := h.svc.PendingPromotionForUser(r.Context(), userID)
	switch {
	case err == nil:
		resp.Pending = &AccountPromotionPending{Role: string(p.Role), RequestedByEmail: p.RequestedByEmail, ExpiresAt: p.ExpiresAt}
	case errors.Is(err, admin.ErrPromotionNotFound):
	default:
		h.logger.Error("read admin promotion", "error", sanitizeLogField(err.Error()))
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

// Accept handles POST /api/v1/me/admin-promotion/accept.
// @Summary Accept becoming a platform administrator
// @Description Needs the token from the e-mailed link and a fresh code from this account's authenticator app (a password or recovery code does not do; a wrong code counts toward the lockout). 404 for a token that is not this account's, used, withdrawn or expired. The administrator is created on the admin console at the first console sign-in.
// @Tags Users
// @Accept json
// @Param request body AccountPromotionAnswer true "Token and code"
// @Success 204 "No Content"
// @Failure 400 {object} apierror.Error "Wrong or reused code (INVALID_CODE)"
// @Failure 404 {object} apierror.Error
// @Failure 422 {object} apierror.Error "The account no longer meets the conditions"
// @Router /me/admin-promotion/accept [post]
func (h *AccountPromotionHandler) Accept(w http.ResponseWriter, r *http.Request) {
	userID, ok := h.account(w, r)
	if !ok {
		return
	}
	var req AccountPromotionAnswer
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if _, err := h.svc.AcceptPromotion(r.Context(), userID, strings.TrimSpace(req.Token), req.Code, accountClient(r)); err != nil {
		switch {
		case errors.Is(err, admin.ErrInvalidMFACode):
			// 400, not 401: the session is fine, and a 401 would send the
			// client into its session refresh.
			apierror.New(http.StatusBadRequest, CodeInvalidAccountCode, "Wrong or already used code. Enter the current code from your authenticator app.").WriteJSON(w)
		case errors.Is(err, admin.ErrAccountLocked):
			apierror.New(http.StatusLocked, "ACCOUNT_LOCKED", "Too many wrong codes. Try again later.").WriteJSON(w)
		default:
			writePromotionError(w, h.logger, err)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Decline handles POST /api/v1/me/admin-promotion/decline.
// @Summary Decline becoming a platform administrator
// @Description Needs the token from the e-mailed link. 404 for a token that is not this account's, used, withdrawn or expired.
// @Tags Users
// @Accept json
// @Param request body AccountPromotionAnswer true "Token"
// @Success 204 "No Content"
// @Failure 404 {object} apierror.Error
// @Router /me/admin-promotion/decline [post]
func (h *AccountPromotionHandler) Decline(w http.ResponseWriter, r *http.Request) {
	userID, ok := h.account(w, r)
	if !ok {
		return
	}
	var req AccountPromotionAnswer
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	if err := h.svc.DeclinePromotion(r.Context(), userID, strings.TrimSpace(req.Token), accountClient(r)); err != nil {
		writePromotionError(w, h.logger, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
