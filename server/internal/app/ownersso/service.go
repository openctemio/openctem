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

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

var errNotBuilt = errors.New("organization sign-in: not built")

// Actor is the person who asks, taken from the session, never from the
// request.
type Actor struct {
	TenantID  shared.ID
	UserID    shared.ID
	SessionID string
	Owner     bool
}

// Deps are what the service needs.
type Deps struct{}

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
