package handler

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/app/signinlock"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AdminByID reads an administrator, for the address of who locked.
type AdminByID interface {
	GetByID(ctx context.Context, id shared.ID) (*admin.AdminUser, error)
}

// AdminSignInLockHandler stops an organization's sign-in connection in an
// emergency and unlocks it (docs/specs/organization-sign-in-emergency-off.md).
type AdminSignInLockHandler struct {
	svc    *signinlock.Service
	admins AdminByID
	logger *logger.Logger
}

// NewAdminSignInLockHandler creates the handler.
func NewAdminSignInLockHandler(svc *signinlock.Service, admins AdminByID, log *logger.Logger) *AdminSignInLockHandler {
	return &AdminSignInLockHandler{svc: svc, admins: admins, logger: log.With("handler", "admin_sign_in_lock")}
}

// ConnectionTurnOffNumbers is what turning a connection off means for people. It
// names nobody.
type ConnectionTurnOffNumbers struct {
	// SignedOut: people whose open sessions end.
	SignedOut int `json:"signed_out"`
	// MayLoseAccess: members with no other known way in.
	MayLoseAccess int `json:"may_lose_access"`
	Owners        int `json:"owners"`
	// OwnersStillIn: owners who get in without this connection.
	OwnersStillIn int `json:"owners_still_in"`
}

// ConnectionTurnOffResponse is what turning a connection off would do, or did.
type ConnectionTurnOffResponse struct {
	// Provider: identity provider type, or saml.
	Provider string `json:"provider"`
	Name     string `json:"name,omitempty"`
	// Required: the organization requires single sign-on.
	Required bool `json:"required"`
	Locked   bool `json:"locked"`
	// Numbers is missing when they could not be counted; the connection is off
	// all the same.
	Numbers             *ConnectionTurnOffNumbers `json:"numbers,omitempty"`
	StoppedRequiring    bool                      `json:"stopped_requiring,omitempty"`
	StopRequiringFailed bool                      `json:"stop_requiring_failed,omitempty"`
}

// ConnectionTurnOffRequest turns a connection off.
type ConnectionTurnOffRequest struct {
	// Reason is shown to the organization's owners.
	Reason string `json:"reason"`
	// Locked: nobody in the organization can add or turn on a connection until it
	// is unlocked. Missing means true.
	Locked *bool `json:"locked,omitempty"`
	// StopRequiring also turns "Require single sign-on" off.
	StopRequiring bool `json:"stop_requiring,omitempty"`
}

// SignInUnlockRequest unlocks an organization's sign-in connections.
type SignInUnlockRequest struct {
	// Reason is shown to the organization's owners.
	Reason string `json:"reason"`
	// LockedAt is the at of the lock to remove. One set later stays: 409.
	LockedAt string `json:"locked_at"`
}

// SignInLockRequest locks an organization's sign-in connections.
type SignInLockRequest struct {
	// Reason is shown to the organization's owners.
	Reason string `json:"reason"`
}

// SignInLockedResponse is what locking did.
type SignInLockedResponse struct {
	// SignedOut: people whose open sessions ended.
	SignedOut int `json:"signed_out"`
}

// SignInLockConnection names a connection.
type SignInLockConnection struct {
	// Provider: identity provider type, or saml.
	Provider string `json:"provider"`
	Name     string `json:"name,omitempty"`
}

// SignInLockResponse is whether an organization's sign-in connections are locked.
type SignInLockResponse struct {
	Locked bool   `json:"locked"`
	At     string `json:"at,omitempty"`
	Reason string `json:"reason,omitempty"`
	// By is the administrator's address, when the account still exists.
	By string `json:"by,omitempty"`
	// TurnedOnSince: connections that are on and were not when it was locked.
	// Turn them off again.
	TurnedOnSince []SignInLockConnection `json:"turned_on_since,omitempty"`
}

func toConnectionTurnOffResponse(r signinlock.Result) ConnectionTurnOffResponse {
	out := ConnectionTurnOffResponse{Provider: r.Connection.Provider, Name: r.Connection.Name, Required: r.Required, Locked: r.Locked,
		StoppedRequiring: r.StoppedRequiring, StopRequiringFailed: r.StopRequiringFailed}
	if n := r.Numbers; n != nil {
		out.Numbers = &ConnectionTurnOffNumbers{SignedOut: n.SignedOut, MayLoseAccess: n.MayLoseAccess, Owners: n.Owners, OwnersStillIn: n.OwnersStillIn}
	}
	return out
}

func (h *AdminSignInLockHandler) writeError(w http.ResponseWriter, err error, what string) {
	switch {
	case errors.Is(err, identityprovider.ErrNotFound):
		apierror.NotFound("sign-in connection").WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("organization").WriteJSON(w)
	case errors.Is(err, consolesetting.ErrReasonRequired):
		apierror.BadRequest("A reason of 1 to 500 characters is required").WriteJSON(w)
	case errors.Is(err, signinlock.ErrNotLocked):
		apierror.Conflict("The sign-in connections of this organization are not locked").WriteJSON(w)
	case errors.Is(err, ssolock.ErrLockChanged):
		apierror.Conflict("The organization was locked again meanwhile. Reload and read the reason first.").WriteJSON(w)
	case errors.Is(err, ssolock.ErrConnectionOn):
		apierror.Conflict("A sign-in connection of this organization is on. Turn it off instead.").WriteJSON(w)
	case errors.Is(err, ssolock.ErrLocked):
		apierror.Conflict("The sign-in connections of this organization are locked already").WriteJSON(w)
	default:
		h.logger.Error(what, "error", logger.SanitizeError(err))
		apierror.InternalServerError("The request failed. Try again.").WriteJSON(w)
	}
}

// PreviewTurnOff handles GET /api/v1/admin/tenants/{tenantId}/sso/connections/{connection_id}/turn-off.
//
// @Summary      Preview turning a sign-in connection off
// @Description  How many people would be signed out, how many members may be left without a way in, and how many owners still get in. Numbers only. Changes nothing.
// @Tags         Admin Organization SSO
// @Produce      json
// @Param        tenantId        path   string  true   "Organization ID"
// @Param        connection_id   path   string  true   "Identity provider or SAML connection ID"
// @Param        stop_requiring  query  bool    false  "Count as if single sign-on were no longer required"
// @Param        locked          query  bool    false  "false: count without the lock. Missing means true"
// @Success      200  {object}  ConnectionTurnOffResponse
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /admin/tenants/{tenantId}/sso/connections/{connection_id}/turn-off [get]
func (h *AdminSignInLockHandler) PreviewTurnOff(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	q := r.URL.Query()
	res, err := h.svc.Preview(r.Context(), signinlock.Request{TenantID: tenantID, ConnectionID: r.PathValue("connection_id"),
		Lock: q.Get("locked") != queryParamFalse, StopRequiring: q.Get("stop_requiring") == queryParamTrue})
	if err != nil {
		h.writeError(w, err, "preview turning a sign-in connection off")
		return
	}
	writeJSON(w, http.StatusOK, toConnectionTurnOffResponse(res))
}

// TurnOff handles POST /api/v1/admin/tenants/{tenantId}/sso/connections/{connection_id}/turn-off.
//
// @Summary      Turn a sign-in connection off at once
// @Description  Needs no owner. Ends the sessions the connection started, and locks the organization's sign-in connections unless locked is false. Works for the last connection too. Needs a reason and a fresh confirmation; recorded in both audit logs, and every owner is told.
// @Tags         Admin Organization SSO
// @Accept       json
// @Produce      json
// @Param        tenantId      path  string                    true  "Organization ID"
// @Param        connection_id path  string                    true  "Identity provider or SAML connection ID"
// @Param        request       body  ConnectionTurnOffRequest  true  "Reason and choices"
// @Success      200  {object}  ConnectionTurnOffResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /admin/tenants/{tenantId}/sso/connections/{connection_id}/turn-off [post]
func (h *AdminSignInLockHandler) TurnOff(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	tenantID, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	var req ConnectionTurnOffRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	res, err := h.svc.TurnOff(r.Context(), actor, signinlock.Request{
		TenantID: tenantID, ConnectionID: r.PathValue("connection_id"), Lock: req.Locked == nil || *req.Locked,
		StopRequiring: req.StopRequiring, Reason: req.Reason,
	}, adminAuditContext(r, tenantID.String()))
	if err != nil {
		h.writeError(w, err, "turn a sign-in connection off")
		return
	}
	writeJSON(w, http.StatusOK, toConnectionTurnOffResponse(res))
}

// LockSetup handles POST /api/v1/admin/tenants/{tenantId}/sso/lock.
//
// @Summary      Lock an organization's sign-in connections
// @Description  For an organization with no connection that is on. Nobody can add or turn on a connection until it is unlocked, and directory provisioning pauses. Ends the open sessions of its single sign-on. Needs a reason and a fresh confirmation; recorded in both audit logs, and every owner is told.
// @Tags         Admin Organization SSO
// @Accept       json
// @Produce      json
// @Param        tenantId  path  string             true  "Organization ID"
// @Param        request   body  SignInLockRequest  true  "Reason"
// @Success      200  {object}  SignInLockedResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error "A connection is on, or it is locked already"
// @Security     BearerAuth
// @Router       /admin/tenants/{tenantId}/sso/lock [post]
func (h *AdminSignInLockHandler) LockSetup(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	tenantID, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	var req SignInLockRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	people, err := h.svc.LockNow(r.Context(), actor, tenantID, req.Reason, adminAuditContext(r, tenantID.String()))
	if err != nil {
		h.writeError(w, err, "lock sign-in connections")
		return
	}
	writeJSON(w, http.StatusOK, SignInLockedResponse{SignedOut: people})
}

// Unlock handles POST /api/v1/admin/tenants/{tenantId}/sso/unlock.
//
// @Summary      Unlock an organization's sign-in connections
// @Description  Connections can be changed again, and directory provisioning continues. Turns nothing on. Needs a reason and a fresh confirmation; recorded in both audit logs, and every owner is told.
// @Tags         Admin Organization SSO
// @Accept       json
// @Produce      json
// @Param        tenantId  path  string               true  "Organization ID"
// @Param        request   body  SignInUnlockRequest  true  "Reason, and the lock it saw"
// @Success      200  {object}  SignInLockResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error "Not locked, or locked again meanwhile"
// @Security     BearerAuth
// @Router       /admin/tenants/{tenantId}/sso/unlock [post]
func (h *AdminSignInLockHandler) Unlock(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	tenantID, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	var req SignInUnlockRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	seen, err := time.Parse(time.RFC3339Nano, req.LockedAt)
	if err != nil {
		apierror.BadRequest("locked_at must be the time of the lock to remove").WriteJSON(w)
		return
	}
	if err := h.svc.Unlock(r.Context(), actor, tenantID, seen, req.Reason, adminAuditContext(r, tenantID.String())); err != nil {
		h.writeError(w, err, "unlock sign-in connections")
		return
	}
	writeJSON(w, http.StatusOK, SignInLockResponse{})
}

// GetLock handles GET /api/v1/admin/tenants/{tenantId}/sso/lock.
//
// @Summary      Get the lock of an organization's sign-in connections
// @Description  Whether they are locked, since when, why and by whom, and which connections were turned on since.
// @Tags         Admin Organization SSO
// @Produce      json
// @Param        tenantId  path  string  true  "Organization ID"
// @Success      200  {object}  SignInLockResponse
// @Security     BearerAuth
// @Router       /admin/tenants/{tenantId}/sso/lock [get]
func (h *AdminSignInLockHandler) GetLock(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := orgIDParam(r)
	if !ok {
		apierror.BadRequest("invalid organization id").WriteJSON(w)
		return
	}
	lock, err := h.svc.Lock(r.Context(), tenantID)
	if err != nil {
		h.writeError(w, err, "read the sign-in lock")
		return
	}
	writeJSON(w, http.StatusOK, h.lockResponse(r.Context(), lock))
}

func (h *AdminSignInLockHandler) lockResponse(ctx context.Context, l *ssolock.Lock) SignInLockResponse {
	if l == nil {
		return SignInLockResponse{}
	}
	out := SignInLockResponse{Locked: true, At: l.LockedAt.UTC().Format(time.RFC3339Nano), Reason: l.Reason}
	for _, c := range l.TurnedOnSince {
		out.TurnedOnSince = append(out.TurnedOnSince, SignInLockConnection{Provider: c.Provider, Name: c.Name})
	}
	if h.admins != nil {
		if a, err := h.admins.GetByID(ctx, l.LockedBy); err == nil && a != nil {
			out.By = a.Email()
		}
	}
	return out
}
