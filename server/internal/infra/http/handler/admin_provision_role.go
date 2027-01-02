package handler

import (
	"context"
	"errors"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/platformrole"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformauthz"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// CodeRoleNeedsApproval: a new administrator was not created because the role
// asked for them needs a second approval, which is asked for an existing
// administrator only.
const CodeRoleNeedsApproval apierror.Code = "ROLE_NEEDS_APPROVAL"

// WithPlatformRoles wires giving a platform role to a new administrator.
func (h *AdminConsoleHandler) WithPlatformRoles(svc *platformrole.Service, second secondApprovalSwitch) *AdminConsoleHandler {
	h.roles, h.second = svc, second
	return h
}

// newAdminRole is the platform role asked for a new administrator
// (adminconsole.NewAdminRole). A refusal that is answered here returns
// errAnswered.
type newAdminRole struct {
	h      *AdminConsoleHandler
	w      http.ResponseWriter
	r      *http.Request
	actor  *admin.AdminUser
	role   platformauthz.RoleKey
	reason string
	needs  bool
}

// newRole is every refusal of the asked role, answered before anything is
// written or any approval is spent.
//
// SECURITY: adding an administrator needs the roster permission; giving them a
// role needs the role permission as well.
func (h *AdminConsoleHandler) newRole(w http.ResponseWriter, r *http.Request, actor *admin.AdminUser, tier admin.AdminRole, breakGlass bool, role, reason string) (*newAdminRole, bool) {
	if !actor.Can(platformauthz.RolesAssign) {
		apierror.Forbidden("insufficient permissions").WriteJSON(w)
		return nil, false
	}
	if h.roles == nil {
		apierror.ServiceUnavailable("Roles cannot be given right now, so nobody was added.").WriteJSON(w)
		return nil, false
	}
	needs, err := h.roles.CheckNew(actor, tier, breakGlass, platformauthz.RoleKey(role), reason)
	if errors.Is(err, admin.ErrBreakGlassHasRoles) {
		apierror.BadRequest("A break-glass administrator cannot be given a role, so nobody was added.").WriteJSON(w)
		return nil, false
	}
	if err != nil {
		writePlatformRoleError(w, err, h.logger)
		return nil, false
	}
	n := &newAdminRole{h: h, w: w, r: r, actor: actor, role: platformauthz.RoleKey(role), reason: reason, needs: needs}
	// Refused here, so no approval of the administrator itself is asked for or
	// spent on a request that cannot go through.
	if !n.allowed() {
		return nil, false
	}
	return n, true
}

// allowed answers the refusal of a role that needs a second approval. An
// approval is given for a named administrator, so while one is needed nobody
// is created: the administrator is added without the role, and the role is
// given (and approved) after.
func (n *newAdminRole) allowed() bool {
	h := n.h
	if !n.needsApproval() || h.approvals == nil {
		return true
	}
	active, err := h.approvals.Active(n.r.Context(), n.actor)
	if err != nil {
		h.logger.Error("four-eyes status", "error", sanitizeLogField(err.Error()))
		apierror.ServiceUnavailable("The approval check could not run, so the change was not made. Try again.").WriteJSON(n.w)
		return false
	}
	if active {
		apierror.New(http.StatusConflict, CodeRoleNeedsApproval,
			"This role needs a second approval, so nobody was added. Add the administrator without it, then give the role on Roles.").WriteJSON(n.w)
		return false
	}
	return true
}

func (n *newAdminRole) needsApproval() bool {
	return n.needs && (n.h.second == nil || n.h.second.Required(n.r.Context()))
}

// Check asks the second approval of the role once the administrator has an
// id: with nobody else to approve it is recorded as one administrator's act.
func (n *newAdminRole) Check(_ context.Context, a *admin.AdminUser) error {
	if !n.needsApproval() {
		return nil
	}
	if !n.allowed() {
		return errAnswered
	}
	if _, ok := requireSecondApprovalWithReason(n.w, n.r, n.h.approvals, n.actor, admin.ApprovalPlatformRoleAssign,
		admin.PlatformRoleTarget(a.ID(), string(n.role)), n.reason, n.h.logger); !ok {
		return errAnswered
	}
	return nil
}

// Create stores the administrator with the role.
func (n *newAdminRole) Create(ctx context.Context, a *admin.AdminUser, userID shared.ID) error {
	return n.h.roles.Create(ctx, n.actor, a, userID, n.role, n.reason,
		platformrole.Client{IP: middleware.ClientIP(n.r), UserAgent: n.r.UserAgent()})
}
