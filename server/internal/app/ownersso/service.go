// Package ownersso is an organization's own view of its sign-in connections
// (docs/specs/organization-sign-in-own-provider.md): its owners and
// administrators see them, and an owner may disconnect one.
//
// Every write proves the person again, in this order: a browser session, the
// organization of that session, the role, the platform switch and the lock.
// The typed proof is read only after every cheaper refusal, and the
// transaction that writes checks them again.
package ownersso

import (
	"context"
	"errors"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/logger"
)

var errNotBuilt = errors.New("organization sign-in: not built")

var (
	// ErrOwnerOnly refuses a write by anyone but an owner.
	ErrOwnerOnly = errors.New("only an owner of the organization can do this")
	// ErrSetByPlatform refuses a write while the platform does not let
	// owners set sign-in up, or while that cannot be read.
	ErrSetByPlatform = errors.New("single sign-on is set by the platform administrator")
)

// Actor is the person who asks, taken from the session, never from the
// request.
type Actor struct {
	TenantID  shared.ID
	UserID    shared.ID
	SessionID string
	Owner     bool
}

// Store reads and removes the organization's connections.
type Store interface {
	Connections(ctx context.Context, tenantID shared.ID) (identityprovider.OwnConnections, error)
	EndsSession(ctx context.Context, tenantID, connectionID shared.ID, sessionID string) (bool, error)
	Check(ctx context.Context, d identityprovider.Disconnection) error
	Disconnect(ctx context.Context, d identityprovider.Disconnection) (identityprovider.Disconnected, error)
}

// Proofs is the typed proof of the person (*authapp.AuthService).
type Proofs interface {
	StepUpMethodFor(ctx context.Context, userID string) (authapp.StepUpMethod, error)
	StepUp(ctx context.Context, actx auditapp.AuditContext, userID, sessionID string, proof authapp.StepUpProof) (time.Time, error)
}

// SetupSwitch is the platform switch that lets owners set sign-in up.
type SetupSwitch interface {
	RequireOwnerSetup(ctx context.Context) error
}

// Locks reads the platform's sign-in lock of an organization; nil: not locked.
type Locks interface {
	Get(ctx context.Context, tenantID shared.ID) (*ssolock.Lock, error)
}

// Sessions stops the access tokens of revoked sessions.
type Sessions interface {
	SessionsRevoked(ctx context.Context, ids []string)
}

// Sockets closes an organization's live connections.
type Sockets interface {
	RevokeOrganization(ctx context.Context, tenantID string)
}

// Owners tells the owners what changed.
type Owners interface {
	ConnectionChanged(ctx context.Context, c authapp.ConnectionChange)
}

// OrganizationLog is the organization's audit log.
type OrganizationLog interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Deps are what the service needs. Sessions, Sockets, Owners,
// OrganizationLog and SocialSignIns may be nil.
type Deps struct {
	Store           Store
	Usage           identityprovider.UsageReader
	Proofs          Proofs
	Setup           SetupSwitch
	Locks           Locks
	Sessions        Sessions
	Sockets         Sockets
	Owners          Owners
	OrganizationLog OrganizationLog
	SocialSignIns   func() (google, microsoft, github bool)
}

// Service reads and disconnects an organization's sign-in connections.
type Service struct {
	d   Deps
	log *logger.Logger
}

// NewService builds the service.
func NewService(d Deps, log *logger.Logger) *Service {
	return &Service{d: d, log: log.With("service", "organization-sso")}
}

// Overview answers the sign-in settings of the actor's organization.
func (s *Service) Overview(context.Context, Actor) (*Overview, error) {
	return nil, errNotBuilt
}

// Removal answers what disconnecting connectionID would do.
func (s *Service) Removal(context.Context, Actor, shared.ID) (*Removal, error) {
	return nil, errNotBuilt
}

// Disconnect removes connectionID for good and ends the sessions opened
// through it.
func (s *Service) Disconnect(context.Context, Actor, shared.ID, authapp.StepUpProof, auditapp.AuditContext) (*Disconnected, error) {
	return nil, errNotBuilt
}
