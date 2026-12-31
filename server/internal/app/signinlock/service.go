// Package signinlock is how a platform administrator stops one sign-in
// connection of an organization at once and keeps it stopped.
//
// Design: docs/specs/organization-sign-in-emergency-off.md.
package signinlock

import (
	"context"
	"errors"
	"fmt"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Admin audit actions.
const (
	ActionTurnedOff = "organization.sso_connection_turned_off"
	ActionLocked    = "organization.sso_locked"
	ActionUnlocked  = "organization.sso_unlocked"
)

// countTimeout bounds the numbers that go with an act that already happened.
const countTimeout = 5 * time.Second

// Errors of the service.
var (
	// ErrNotLocked refuses to unlock an organization that is not locked.
	ErrNotLocked = fmt.Errorf("%w: the sign-in of this organization is not locked", shared.ErrConflict)
	errNoActor   = errors.New("stopping, locking or unlocking sign-in needs an administrator")
)

// Store stops connections and keeps the lock.
type Store interface {
	Connection(ctx context.Context, tenantID shared.ID, connectionID string) (ssolock.Connection, error)
	SignedInThrough(ctx context.Context, tenantID shared.ID, connectionID string, lock bool) (int, error)
	TurnOff(ctx context.Context, in ssolock.TurnOff) (ssolock.TurnedOff, error)
	Lock(ctx context.Context, in ssolock.LockRequest) ([]ssolock.Session, error)
	Unlock(ctx context.Context, tenantID shared.ID, seen time.Time) (bool, error)
	Get(ctx context.Context, tenantID shared.ID) (*ssolock.Lock, error)
	TurnedOnSince(ctx context.Context, tenantID shared.ID) ([]ssolock.Connection, error)
}

// Sessions makes the access tokens of ended sessions stop at once.
type Sessions interface {
	SessionsRevoked(ctx context.Context, sessionIDs []string)
}

// Sockets closes the live connections of an organization; a client whose
// session still works connects again.
type Sockets interface {
	RevokeOrganization(ctx context.Context, tenantID string)
}

// Owners tells the organization's owners.
type Owners interface {
	ConnectionChanged(ctx context.Context, c auth.ConnectionChange)
}

// PlatformLog is the administrators' audit log.
type PlatformLog interface {
	Create(ctx context.Context, log *admin.AuditLog) error
}

// OrganizationLog is the organization's audit log.
type OrganizationLog interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Deps is what the service needs. Store and Usage are required.
type Deps struct {
	Store           Store
	Usage           identityprovider.UsageReader
	Sessions        Sessions
	Sockets         Sockets
	Owners          Owners
	PlatformLog     PlatformLog
	OrganizationLog OrganizationLog
	// SocialSignIns says which social sign-ins the installation has on.
	SocialSignIns func() (google, microsoft, github bool)
	// StopRequiring turns "Require single sign-on" of the organization off.
	StopRequiring func(ctx context.Context, tenantID shared.ID, actx auditapp.AuditContext) error
}

// Service stops connections and unlocks organizations.
type Service struct {
	Deps
	log *logger.Logger
}

// NewService creates the service.
func NewService(d Deps, log *logger.Logger) *Service {
	return &Service{Deps: d, log: log.With("service", "sign-in-lock")}
}

// Numbers is what stopping a connection means for people.
type Numbers struct {
	SignedOut     int // people whose sessions end
	MayLoseAccess int // members with no other known way in
	Owners        int
	OwnersStillIn int
}

// Result is the numbers before the act, or the act and its numbers.
type Result struct {
	Connection ssolock.Connection
	Locked     bool
	// Required: the organization required single sign-on (false when unknown).
	Required bool
	// Numbers is nil when they could not be counted after the act.
	Numbers *Numbers
	// StoppedRequiring, StopRequiringFailed: what became of Request.StopRequiring.
	StoppedRequiring    bool
	StopRequiringFailed bool
}

// Request is one act.
type Request struct {
	TenantID     shared.ID
	ConnectionID string
	// Lock keeps owners from turning any connection on until it is unlocked.
	Lock bool
	// StopRequiring also stops requiring single sign-on, so members can use
	// their passwords.
	StopRequiring bool
	Reason        string
}

// Preview says what TurnOff would do now with in, whose reason is not needed. It
// changes nothing.
func (s *Service) Preview(ctx context.Context, in Request) (Result, error) {
	c, err := s.Store.Connection(ctx, in.TenantID, in.ConnectionID)
	if err != nil {
		return Result{}, err
	}
	lock, err := s.Store.Get(ctx, in.TenantID)
	if err != nil {
		return Result{}, err
	}
	out, err := s.Store.SignedInThrough(ctx, in.TenantID, in.ConnectionID, in.Lock || lock != nil)
	if err != nil {
		return Result{}, err
	}
	u, err := s.usage(ctx, in.TenantID, in.ConnectionID, in.StopRequiring)
	if err != nil {
		return Result{}, err
	}
	return Result{Connection: c, Locked: lock != nil, Required: u.Required, Numbers: numbers(out, u)}, nil
}

func (s *Service) usage(ctx context.Context, tenantID shared.ID, connectionID string, stopRequiring bool) (identityprovider.ConnectionUsage, error) {
	q := identityprovider.UsageQuery{TenantID: tenantID, ConnectionID: connectionID, AsIfNotRequired: stopRequiring}
	if s.SocialSignIns != nil {
		q.SocialGoogle, q.SocialMicrosoft, q.SocialGitHub = s.SocialSignIns()
	}
	return s.Usage.ConnectionUsage(ctx, q)
}

func numbers(signedOut int, u identityprovider.ConnectionUsage) *Numbers {
	return &Numbers{SignedOut: signedOut, MayLoseAccess: u.MayLoseAccess, Owners: u.Owners, OwnersStillIn: u.OwnersStillIn}
}

// TurnOff stops the connection. The caller checked the administrator's right,
// that the organization is in reach, and a code entered for this act. Once the
// connection is off nothing that fails later is returned as an error: the act
// happened, and Result says what did not follow.
func (s *Service) TurnOff(ctx context.Context, actor *admin.AdminUser, in Request, actx auditapp.AuditContext) (Result, error) {
	if actor == nil {
		return Result{}, errNoActor
	}
	reason, err := consolesetting.CheckReason(in.Reason)
	if err != nil {
		return Result{}, err
	}
	off, err := s.Store.TurnOff(ctx, ssolock.TurnOff{TenantID: in.TenantID, ConnectionID: in.ConnectionID, Lock: in.Lock,
		Reason: reason, By: actor.ID(), At: time.Now().UTC()})
	if err != nil {
		return Result{}, err
	}
	ctx = context.WithoutCancel(ctx)
	s.cut(ctx, in.TenantID, off.Sessions)

	out := Result{Connection: off.Connection, Locked: off.Locked}
	countCtx, cancel := context.WithTimeout(ctx, countTimeout)
	u, err := s.usage(countCtx, in.TenantID, in.ConnectionID, in.StopRequiring)
	cancel()
	if err != nil {
		s.log.Error("count what turning off a sign-in connection meant", "tenant_id", in.TenantID.String(), "error", logger.SanitizeError(err))
	} else {
		out.Numbers, out.Required = numbers(off.People(), u), u.Required
	}
	// Also when the count failed and it is not known whether it is required.
	if in.StopRequiring && (err != nil || u.Required) {
		out.StoppedRequiring = s.stopRequiring(ctx, in.TenantID)
		out.StopRequiringFailed = !out.StoppedRequiring
	}

	facts := map[string]any{
		"connection_id": in.ConnectionID, "provider": off.Provider, "name": off.Name,
		"locked": off.Locked, "sessions_ended": len(off.Sessions), "people_signed_out": off.People(),
		"changes_closed": off.ChangesClosed, "stopped_requiring": out.StoppedRequiring, "stop_requiring_failed": out.StopRequiringFailed,
	}
	s.record(ctx, actor, in.TenantID, ActionTurnedOff, auditdom.ActionSSOConnectionTurnedOff, auditdom.SeverityCritical,
		"The platform administrator turned a sign-in connection off", facts, reason, actx)
	s.tell(ctx, auth.ConnectionChange{TenantID: in.TenantID, Action: auth.ConnectionStopped, Provider: off.Provider, Name: off.Name,
		ByPlatform: true, Reason: reason, Locked: off.Locked})
	return out, nil
}

// cut stops the access tokens and live connections of ended sessions.
func (s *Service) cut(ctx context.Context, tenantID shared.ID, ended []ssolock.Session) {
	if s.Sessions != nil {
		ids := make([]string, 0, len(ended))
		for _, x := range ended {
			ids = append(ids, x.ID)
		}
		s.Sessions.SessionsRevoked(ctx, ids)
	}
	if s.Sockets != nil {
		s.Sockets.RevokeOrganization(ctx, tenantID.String())
	}
}

// LockNow locks an organization that has no connection that is on, for when the
// dangerous one was removed already, and returns how many people it signed out. The
// caller checked what it checks for TurnOff.
func (s *Service) LockNow(ctx context.Context, actor *admin.AdminUser, tenantID shared.ID, reason string, actx auditapp.AuditContext) (int, error) {
	if actor == nil {
		return 0, errNoActor
	}
	reason, err := consolesetting.CheckReason(reason)
	if err != nil {
		return 0, err
	}
	ended, err := s.Store.Lock(ctx, ssolock.LockRequest{TenantID: tenantID, Reason: reason, By: actor.ID(), At: time.Now().UTC()})
	if err != nil {
		return 0, err
	}
	ctx = context.WithoutCancel(ctx)
	s.cut(ctx, tenantID, ended)
	people := ssolock.People(ended)
	s.record(ctx, actor, tenantID, ActionLocked, auditdom.ActionSSOLocked, auditdom.SeverityCritical,
		"The platform administrator locked the sign-in connections",
		map[string]any{"sessions_ended": len(ended), "people_signed_out": people}, reason, actx)
	s.tell(ctx, auth.ConnectionChange{TenantID: tenantID, Action: auth.ConnectionsLocked, ByPlatform: true, Reason: reason, Locked: true})
	return people, nil
}

func (s *Service) stopRequiring(ctx context.Context, tenantID shared.ID) bool {
	if s.StopRequiring == nil {
		return false
	}
	if err := s.StopRequiring(ctx, tenantID, unnamed(tenantID)); err != nil {
		s.log.Error("stop requiring single sign-on with its connection", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return false
	}
	return true
}

// Unlock lets connections be changed again. It turns nothing on. seen is when the
// organization was locked, as the administrator saw it: a later lock stays.
func (s *Service) Unlock(ctx context.Context, actor *admin.AdminUser, tenantID shared.ID, seen time.Time, reason string, actx auditapp.AuditContext) error {
	if actor == nil {
		return errNoActor
	}
	reason, err := consolesetting.CheckReason(reason)
	if err != nil {
		return err
	}
	had, err := s.Store.Unlock(ctx, tenantID, seen)
	if err != nil {
		return err
	}
	if !had {
		return ErrNotLocked
	}
	ctx = context.WithoutCancel(ctx)
	s.record(ctx, actor, tenantID, ActionUnlocked, auditdom.ActionSSOUnlocked, auditdom.SeverityHigh,
		"The platform administrator unlocked the sign-in connections", map[string]any{}, reason, actx)
	s.tell(ctx, auth.ConnectionChange{TenantID: tenantID, Action: auth.ConnectionUnlocked, ByPlatform: true, Reason: reason})
	return nil
}

// Lock returns the organization's lock with what was turned on since, nil when it is
// not locked.
func (s *Service) Lock(ctx context.Context, tenantID shared.ID) (*ssolock.Lock, error) {
	lock, err := s.Store.Get(ctx, tenantID)
	if err != nil || lock == nil {
		return nil, err
	}
	if lock.TurnedOnSince, err = s.Store.TurnedOnSince(ctx, tenantID); err != nil {
		return nil, err
	}
	return lock, nil
}

func (s *Service) tell(ctx context.Context, c auth.ConnectionChange) {
	if s.Owners != nil {
		s.Owners.ConnectionChanged(ctx, c)
	}
}

// unnamed is what the organization's log is told about who acted: a platform
// administrator, without address or browser. The platform's own log has the person.
func unnamed(tenantID shared.ID) auditapp.AuditContext {
	return auditapp.AuditContext{TenantID: tenantID.String(), ActorEmail: auditapp.PlatformActor}
}

// record writes the act, with its reason among the facts, to both audit logs. It
// happened, so a failure is logged, not returned.
func (s *Service) record(ctx context.Context, actor *admin.AdminUser, tenantID shared.ID, platformAction string,
	action auditdom.Action, severity auditdom.Severity, message string, facts map[string]any, reason string, actx auditapp.AuditContext) {
	facts["reason"] = reason
	if s.PlatformLog != nil {
		entry := admin.NewAuditLogBuilder(actor, platformAction).
			Resource("tenant", &tenantID, "").
			Request("POST", "", facts).
			Context(actx.ActorIP, actx.UserAgent).
			Critical().Build()
		if err := s.PlatformLog.Create(ctx, entry); err != nil {
			s.log.Error("write a sign-in lock act to the platform audit log", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
	}
	if s.OrganizationLog != nil {
		event := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeSettings, tenantID.String()).
			WithMessage(message).WithSeverity(severity)
		for k, v := range facts {
			event = event.WithMetadata(k, v)
		}
		if err := s.OrganizationLog.LogEvent(ctx, unnamed(tenantID), event); err != nil {
			s.log.Error("write a sign-in lock act to the organization's audit log", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
	}
}
