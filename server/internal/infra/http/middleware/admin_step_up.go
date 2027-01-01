package middleware

// Route-level step-up for protected console actions (RFC-022, research on the
// admin plane): every identity, privilege and platform-trust change asks for a
// fresh authenticator code, or rides the step-up window of the same console
// session. The rule is declared in the route table, not in each handler, so a
// new protected route cannot forget it (see the admin route inventory test).

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AdminStepUpHeader carries the fresh authenticator code of a protected
// console action. A header, not the body, so one middleware serves every
// route whatever its body looks like.
const AdminStepUpHeader = "X-Admin-Step-Up"

// AdminConfirmHeader carries the random value of the dialog whose unlock
// confirmed this request.
const AdminConfirmHeader = "X-Admin-Confirm"

// Codes of the route-level step-up refusals. ADMIN_STEP_UP_REQUIRED tells the
// console to ask for a code and retry with AdminStepUpHeader.
const (
	CodeAdminStepUpRequired    apierror.Code = "ADMIN_STEP_UP_REQUIRED"
	CodeAdminStepUpUnavailable apierror.Code = "STEP_UP_UNAVAILABLE"
	// CodeAdminStepUpWebAuthn: the console requires security keys; confirm
	// through the WebAuthn step-up and retry inside its window.
	CodeAdminStepUpWebAuthn apierror.Code = "WEBAUTHN_REQUIRED"
)

// adminSteppedUpKey marks a request whose route-level step-up passed.
const adminSteppedUpKey logger.ContextKey = "admin_stepped_up"

// AdminSteppedUp reports whether this request passed RequireAdminStepUp, so a
// handler that also checks a code does not ask for a second one.
func AdminSteppedUp(ctx context.Context) bool {
	v, _ := ctx.Value(adminSteppedUpKey).(bool)
	return v
}

// AdminStepUpConfirmer checks a protected action (adminconsole.Service).
type AdminStepUpConfirmer interface {
	ConfirmProtected(ctx context.Context, a *admin.AdminUser, sess *admin.Session, code, purpose string, client AdminStepUpClient) error
}

// AdminStepUpClient is who asked, for the audit row.
type AdminStepUpClient struct {
	IP        string
	UserAgent string
}

// AdminStepUpFunc adapts a function to AdminStepUpConfirmer.
type AdminStepUpFunc func(ctx context.Context, a *admin.AdminUser, sess *admin.Session, code, purpose string, client AdminStepUpClient) error

// ConfirmProtected implements AdminStepUpConfirmer.
func (f AdminStepUpFunc) ConfirmProtected(ctx context.Context, a *admin.AdminUser, sess *admin.Session, code, purpose string, client AdminStepUpClient) error {
	return f(ctx, a, sess, code, purpose, client)
}

// RequireAdminStepUp gates a protected console action. It runs after
// Authenticate and the role guard. A nil confirmer refuses every request: a
// protected action never runs unconfirmed.
func RequireAdminStepUp(c AdminStepUpConfirmer, purpose string) func(http.Handler) http.Handler {
	return requireStepUp(c, purpose, stepUpWindow)
}

// RequireAdminFreshStepUp gates an action that adds or replaces a sign-in
// factor, or turns the factor policy: it never rides the session's step-up
// window. It accepts a fresh authenticator code, or a security-key
// confirmation given for this very action within admin.FreshStepUpWindow,
// which it spends. The refusal names the action (details.action), so the
// console can ask the key for exactly this one.
func RequireAdminFreshStepUp(c AdminStepUpConfirmer, purpose string) func(http.Handler) http.Handler {
	return requireStepUp(c, purpose, stepUpFresh)
}

// RequireAdminFreshStepUpOpensWindow is RequireAdminFreshStepUp for the
// action that is the gateway to every other protected action (elevating the
// session to a higher role): it never rides a window opened by another
// action, and its own fresh proof then opens the session's step-up window.
func RequireAdminFreshStepUpOpensWindow(c AdminStepUpConfirmer, purpose string) func(http.Handler) http.Handler {
	return requireStepUp(c, purpose, stepUpFreshOpensWindow)
}

// AdminStepUpDetails tells the console what its dialog may promise.
type AdminStepUpDetails struct {
	// Action is the one action a security key has to confirm. The refusal has
	// no details when the session's step-up window applies.
	Action string `json:"action"`
	// EveryTime: the action asks each time and its confirmation covers no
	// other action.
	EveryTime bool `json:"every_time,omitempty"`
}

type stepUpMode int

const (
	stepUpWindow stepUpMode = iota
	stepUpFresh
	stepUpFreshOpensWindow
)

func requireStepUp(c AdminStepUpConfirmer, purpose string, mode stepUpMode) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor := GetAdminUser(r.Context())
			if actor == nil {
				apierror.Unauthorized("administrator session required").WriteJSON(w)
				return
			}
			if c == nil {
				apierror.ServiceUnavailable("This action is not available").WriteJSON(w)
				return
			}
			code := strings.TrimSpace(r.Header.Get(AdminStepUpHeader))
			client := AdminStepUpClient{IP: ClientIP(r), UserAgent: r.UserAgent()}
			ctx := r.Context()
			switch mode {
			case stepUpFresh:
				ctx = admin.WithFreshStepUp(ctx)
			case stepUpFreshOpensWindow:
				ctx = admin.WithFreshStepUpOpensWindow(ctx)
			}
			refuse := func(status int, code apierror.Code, message string) {
				e := apierror.New(status, code, message)
				if mode != stepUpWindow {
					e = e.WithDetails(AdminStepUpDetails{Action: purpose, EveryTime: mode == stepUpFresh})
				}
				e.WriteJSON(w)
			}
			err := c.ConfirmProtected(ctx, actor, GetAdminSession(r.Context()), code, purpose, client)
			switch {
			case err == nil:
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), adminSteppedUpKey, true)))
			case errors.Is(err, admin.ErrStepUpRequired):
				refuse(http.StatusUnauthorized, CodeAdminStepUpRequired,
					"Confirm this action with a fresh code from your authenticator")
			case errors.Is(err, admin.ErrStepUpUnavailable):
				refuse(http.StatusForbidden, CodeAdminStepUpUnavailable,
					"Enroll the console authenticator (sign in with your password and TOTP) to confirm this action")
			case errors.Is(err, admin.ErrWebAuthnRequired):
				refuse(http.StatusForbidden, CodeAdminStepUpWebAuthn,
					"Confirm this action with your security key or passkey")
			case errors.Is(err, admin.ErrInvalidMFACode):
				refuse(http.StatusUnauthorized, CodeAdminStepUpRequired,
					"Invalid or already used code; wait for your authenticator to show a new one")
			default:
				// The confirmer logs the cause; the caller learns nothing more.
				apierror.InternalServerError("could not verify the code").WriteJSON(w)
			}
		})
	}
}
