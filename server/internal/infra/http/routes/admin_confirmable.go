package routes

// An unlock may also confirm one action on one target, so the administrator
// types one code (docs/specs/console-one-code.md). The allowlist is here,
// next to the route table: an action that is not listed asks for its own code
// after the unlock, as before.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformauthz"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// confirmableAction is a console action one unlock may also confirm.
type confirmableAction struct {
	route string // "METHOD /pattern", the key of its permission
	param string // path value naming the target; empty: the target is settingsTarget
}

const (
	settingsTarget = "settings"
	tenantParam    = "tenantId"
	userParam      = "user_id"
)

var confirmableActions = map[string]confirmableAction{
	"organization.suspend":          {"POST /api/v1/admin/tenants/{tenantId}/suspend", tenantParam},
	"organization.unsuspend":        {"POST /api/v1/admin/tenants/{tenantId}/unsuspend", tenantParam},
	"organization.owner_create":     {"POST /api/v1/admin/tenants/{tenantId}/users", tenantParam},
	"organization.owner_setup_link": {"POST /api/v1/admin/platform-users/{user_id}/setup-link", userParam},
	"platform_user.reset_link":      {"POST /api/v1/admin/platform-users/{user_id}/reset-link", userParam},
	"platform_user.mark_verified":   {"POST /api/v1/admin/platform-users/{user_id}/mark-verified", userParam},
	"settings.email":                {"PUT /api/v1/admin/settings/email/", ""},
}

// canonicalTarget is the one spelling of a target, or false when value cannot
// name one for this action.
func (c confirmableAction) canonicalTarget(value string) (string, bool) {
	if c.param == "" {
		return settingsTarget, value == settingsTarget
	}
	id, err := shared.IDFromString(value)
	if err != nil {
		return "", false
	}
	return id.String(), true
}

// withStepUpTarget puts the target of a confirmable action's request on the
// context its step-up check reads.
func withStepUpTarget(purpose string, check Middleware) Middleware {
	c, ok := confirmableActions[purpose]
	if !ok {
		return check
	}
	return func(next http.Handler) http.Handler {
		checked := check(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			value := settingsTarget
			if c.param != "" {
				value = r.PathValue(c.param)
			}
			if target, ok := c.canonicalTarget(value); ok {
				r = r.WithContext(admin.WithStepUpTarget(r.Context(), target))
			}
			checked.ServeHTTP(w, r)
		})
	}
}

// elevateBodyLimit is the size the elevate handler accepts.
const elevateBodyLimit = 4096

// elevateConfirm checks the optional confirm of an elevation request before
// any code is looked at: the action is on the allowlist, the target can name
// one, and the requested role holds the action's permission. A refused
// request grants nothing and spends nothing. Only what passed reaches the
// handler, on the context.
func elevateConfirm(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, elevateBodyLimit))
		if err != nil {
			apierror.BadRequest("invalid request body").WriteJSON(w)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var req struct {
			Role    string `json:"role"`
			Confirm *struct {
				Action string `json:"action"`
				Target string `json:"target"`
			} `json:"confirm"`
		}
		// Decoded as the handler decodes; a body it cannot read is refused
		// there and carries no confirmation.
		if json.NewDecoder(bytes.NewReader(body)).Decode(&req) != nil || req.Confirm == nil {
			next.ServeHTTP(w, r)
			return
		}
		action := req.Confirm.Action
		c, listed := confirmableActions[action]
		if !listed {
			apierror.BadRequest("This action cannot be confirmed while unlocking").WriteJSON(w)
			return
		}
		target, ok := c.canonicalTarget(strings.TrimSpace(req.Confirm.Target))
		if !ok {
			apierror.BadRequest("Name what the confirmed action applies to").WriteJSON(w)
			return
		}
		role, ok := platformauthz.ElevationTarget(req.Role)
		if !ok || !platformauthz.RolePermissions(role).Has(adminRoutePermissions[c.route]) {
			apierror.BadRequest("That role cannot do the action to be confirmed").WriteJSON(w)
			return
		}
		next.ServeHTTP(w, r.WithContext(admin.WithStepUpConfirmation(r.Context(),
			admin.StepUpConfirmation{Action: action, Target: target})))
	})
}
