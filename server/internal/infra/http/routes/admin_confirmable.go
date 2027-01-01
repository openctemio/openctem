package routes

// An unlock may also confirm one action on one target, so the administrator
// types one code (docs/specs/console-one-code.md). The allowlist is here,
// next to the route table: an action that is not listed asks for its own code
// after the unlock, as before. The confirmation is bound to the action, the
// target and a random value only the requesting dialog holds.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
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

// Bounds of a dialog's random value, in hex characters.
const (
	minNonceHex = 32
	maxNonceHex = 128
)

// hashNonce is what is stored of a dialog's random value.
func hashNonce(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:])
}

func isHex(value string, minLen, maxLen int) bool {
	if len(value) < minLen || len(value) > maxLen {
		return false
	}
	return strings.Trim(value, "0123456789abcdef") == ""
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
				if nonce := r.Header.Get(middleware.AdminConfirmHeader); nonce != "" {
					target = admin.BoundStepUpTarget(target, hashNonce(nonce))
				}
				ctx := admin.WithStepUpTarget(r.Context(), target)
				r = r.WithContext(admin.WithPaidByUnlockRecord(ctx))
			}
			checked.ServeHTTP(w, r)
		})
	}
}

// confirmRequest is the confirm of an elevation, or of the security-key
// request before it.
type confirmRequest struct {
	Action    string `json:"action"`
	Target    string `json:"target"`
	Nonce     string `json:"nonce"`
	NonceHash string `json:"nonce_hash"`
}

// allowed checks the action against the allowlist and returns it with the one
// spelling of its target.
func (req confirmRequest) allowed() (confirmableAction, string, string) {
	c, listed := confirmableActions[req.Action]
	if !listed {
		return c, "", "This action cannot be confirmed while unlocking"
	}
	target, ok := c.canonicalTarget(strings.TrimSpace(req.Target))
	if !ok {
		return c, "", "Name what the confirmed action applies to"
	}
	return c, target, ""
}

// peekBody reads a body and leaves it for the handler.
func peekBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return nil, false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, true
}

// Sizes the elevate and security-key request handlers accept.
const (
	elevateBodyLimit       = 4096
	stepUpOptionsBodyLimit = 1024
)

// elevateConfirm checks the optional confirm of an elevation request before
// any code is looked at: the action is on the allowlist, the target can name
// one, the dialog sent its random value and the requested role holds the
// action's permission. A refused request grants nothing and spends nothing.
// Only what passed reaches the handler, on the context; so does what a
// security-key confirmation must have named to pay for this request.
func elevateConfirm(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := peekBody(w, r, elevateBodyLimit)
		if !ok {
			return
		}
		var req struct {
			Role    string          `json:"role"`
			Confirm *confirmRequest `json:"confirm"`
		}
		// Decoded as the handler decodes; a body it cannot read is refused
		// there and carries no confirmation.
		if json.NewDecoder(bytes.NewReader(body)).Decode(&req) != nil {
			next.ServeHTTP(w, r)
			return
		}
		ctx := r.Context()
		var confirmation *admin.StepUpConfirmation
		if req.Confirm != nil {
			c, target, refusal := req.Confirm.allowed()
			if refusal != "" {
				apierror.BadRequest(refusal).WriteJSON(w)
				return
			}
			if !isHex(req.Confirm.Nonce, minNonceHex, maxNonceHex) {
				apierror.BadRequest("Send the random value of this confirmation").WriteJSON(w)
				return
			}
			role, ok := platformauthz.ElevationTarget(req.Role)
			if !ok || !platformauthz.RolePermissions(role).Has(adminRoutePermissions[c.route]) {
				apierror.BadRequest("That role cannot do the action to be confirmed").WriteJSON(w)
				return
			}
			confirmation = &admin.StepUpConfirmation{Action: req.Confirm.Action, Target: target, NonceHash: hashNonce(req.Confirm.Nonce)}
			ctx = admin.WithStepUpConfirmation(ctx, *confirmation)
		}
		ctx = admin.WithStepUpTarget(ctx, admin.UnlockProofTarget(confirmation))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// stepUpOptionsConfirm checks what a security-key request says an unlock will
// confirm, so that the key's answer is kept for exactly that.
func stepUpOptionsConfirm(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := peekBody(w, r, stepUpOptionsBodyLimit)
		if !ok {
			return
		}
		var req struct {
			Action  string          `json:"action"`
			Confirm *confirmRequest `json:"confirm"`
		}
		if json.NewDecoder(bytes.NewReader(body)).Decode(&req) != nil || req.Confirm == nil {
			next.ServeHTTP(w, r)
			return
		}
		if req.Action != admin.ElevateAction {
			apierror.BadRequest("Only an unlock also confirms another action").WriteJSON(w)
			return
		}
		_, target, refusal := req.Confirm.allowed()
		if refusal != "" {
			apierror.BadRequest(refusal).WriteJSON(w)
			return
		}
		if !isHex(req.Confirm.NonceHash, sha256.Size*2, sha256.Size*2) {
			apierror.BadRequest("Send the hash of this confirmation's random value").WriteJSON(w)
			return
		}
		proof := admin.UnlockProofTarget(&admin.StepUpConfirmation{Action: req.Confirm.Action, Target: target, NonceHash: req.Confirm.NonceHash})
		next.ServeHTTP(w, r.WithContext(admin.WithStepUpTarget(r.Context(), proof)))
	})
}
