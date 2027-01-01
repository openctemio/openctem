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
	"slices"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/organizationsetup"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
	"github.com/openctemio/openctem/server/pkg/logger"
)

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
	StepUpMethodFor(ctx context.Context, userID, tenantID string) (authapp.StepUpMethod, error)
	StepUp(ctx context.Context, actx auditapp.AuditContext, userID, sessionID string, proof authapp.StepUpProof) (time.Time, error)
	CompanySetupFor(ctx context.Context, userID, sessionID, tenantID string) (*authapp.CompanySetup, error)
	SignInConnection(ctx context.Context, userID, sessionID string) (connection, organization shared.ID, err error)
	AnotherOwnerHasCode(ctx context.Context, tenantID, userID string) (bool, error)
	EnableMFAWithProof(ctx context.Context, actx auditapp.AuditContext, userID, sessionID string, proof authapp.SetupProof, setupToken, code string) (codes []string, activated bool, err error)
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

// DraftNotices tells people about a prepared setup (*authapp.SSOChangeService).
type DraftNotices interface {
	DraftWaiting(ctx context.Context, n authapp.DraftNotice)
	DraftSentBack(ctx context.Context, n authapp.DraftNotice)
}

// OrganizationLog is the organization's audit log.
type OrganizationLog interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Deps are what the service needs. Sessions, Sockets, Owners,
// OrganizationLog and SocialSignIns may be nil.
type Deps struct {
	Store           Store
	Drafts          ssodraft.Repository
	Usage           identityprovider.UsageReader
	Proofs          Proofs
	Setup           SetupSwitch
	Locks           Locks
	Sessions        Sessions
	Sockets         Sockets
	Owners          Owners
	OrganizationLog OrganizationLog
	Notices         DraftNotices
	SocialSignIns   func() (google, microsoft, github bool)

	// What the draft operations need.
	TurnOns    ssodraft.TurnOnStore
	Tester     DraftTester
	Sealer     Sealer
	Admissions Admissions
	// AppURL is the public address of the app; return addresses are built from it.
	AppURL string
}

// DraftTester runs test sign-ins of drafts (*authapp.SSOService).
type DraftTester interface {
	StartDraftTest(ctx context.Context, tenantID shared.ID, requesterID, appURL string, draftID shared.ID, revision int) (*authapp.SSOTestStart, error)
	DraftTestResult(ctx context.Context, tenantID shared.ID, requesterID, testID string) (*authapp.SSOTestResult, shared.ID, error)
}

// Sealer encrypts a client secret before it is stored (crypto.Encryptor).
type Sealer interface {
	EncryptString(plaintext string) (string, error)
}

// Admissions says who a connection would let in, with the rules sign-in itself
// uses (*authapp.SSOService).
type Admissions interface {
	// NewPeople answers the domains whose people would get in without being
	// invited, and their role. replaced is nil for a new connection.
	NewPeople(ctx context.Context, tenantID shared.ID, replaced *ssodraft.Replaced, workspaceDomain string) (domains []string, role string, err error)
	// SameWorkspace reports whether the connection already lets the Google
	// Workspace in.
	SameWorkspace(ctx context.Context, tenantID shared.ID, replaced *ssodraft.Replaced, workspaceDomain string) (bool, error)
	// RoomForConnection refuses a connection the plan has no room for.
	RoomForConnection(ctx context.Context, tenantID shared.ID) error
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

// audit records an act that already happened; a failed entry is logged and does
// not undo it.
func (s *Service) audit(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) {
	if s.d.OrganizationLog == nil {
		return
	}
	if err := s.d.OrganizationLog.LogEvent(ctx, actx, event); err != nil {
		s.log.Error("could not write the audit entry of a sign-in change", "action", string(event.Action), "error", err)
	}
}

// Overview answers the sign-in settings of the actor's organization. The
// caller's role is checked by the route.
func (s *Service) Overview(ctx context.Context, a Actor) (*Overview, error) {
	own, err := s.d.Store.Connections(ctx, a.TenantID)
	if err != nil {
		return nil, err
	}
	setup, err := s.setup(ctx, a.TenantID)
	if err != nil {
		return nil, err
	}
	out := &Overview{Setup: setup, SSORequired: own.Required, Connections: make([]Connection, 0, len(own.Connections))}
	for _, c := range own.Connections {
		u, err := s.usage(ctx, a.TenantID, c.ID)
		if errors.Is(err, identityprovider.ErrNotFound) {
			continue // removed since it was listed
		}
		if err != nil {
			return nil, err
		}
		out.Connections = append(out.Connections, connectionView(c, u))
	}
	return out, s.draftOverview(ctx, a, out)
}

func connectionView(c identityprovider.OwnConnection, u identityprovider.ConnectionUsage) Connection {
	setBy := SetByPlatform
	if c.ByOrganization {
		setBy = SetByOrganization
	}
	return Connection{
		ID: c.ID.String(), Provider: c.Provider, Name: c.Name, DirectoryID: c.DirectoryID, ClientID: c.ClientID,
		Domains: c.Domains, On: c.On, SetBy: setBy, CanSignIn: u.CanSignIn, Members: u.Members,
		ClientSecretExpiresOn: c.ClientSecretExpiresOn,
	}
}

// setup says whether the organization may set sign-in up: the platform switch
// first, then the lock.
func (s *Service) setup(ctx context.Context, tenantID shared.ID) (Setup, error) {
	var out Setup
	lock, err := s.d.Locks.Get(ctx, tenantID)
	if err != nil {
		return out, err
	}
	if lock != nil {
		out.Lock = &Lock{At: lock.LockedAt, Reason: lock.Reason}
	}
	switch {
	case s.allowedByPlatform(ctx) != nil:
		out.Reason = ReasonSetByPlatform
	case lock != nil:
		out.Reason = ReasonLocked
	default:
		out.Allowed = true
	}
	return out, nil
}

// allowedByPlatform is ErrSetByPlatform while the platform does not let owners
// set sign-in up, or while that cannot be read.
func (s *Service) allowedByPlatform(ctx context.Context) error {
	if err := s.d.Setup.RequireOwnerSetup(ctx); err != nil {
		if !errors.Is(err, organizationsetup.ErrSetByPlatform) {
			s.log.Error("read whether owners may set sign-in up", "error", logger.SanitizeError(err))
		}
		return ErrSetByPlatform
	}
	return nil
}

func (s *Service) social() (google, microsoft, github bool) {
	if s.d.SocialSignIns == nil {
		return false, false, false
	}
	return s.d.SocialSignIns()
}

func (s *Service) usage(ctx context.Context, tenantID, connectionID shared.ID) (identityprovider.ConnectionUsage, error) {
	q := identityprovider.UsageQuery{TenantID: tenantID, ConnectionID: connectionID.String()}
	q.SocialGoogle, q.SocialMicrosoft, q.SocialGitHub = s.social()
	return s.d.Usage.ConnectionUsage(ctx, q)
}

// Removal answers what disconnecting connectionID would do.
func (s *Service) Removal(ctx context.Context, a Actor, connectionID shared.ID) (*Removal, error) {
	if !a.Owner {
		return nil, ErrOwnerOnly
	}
	u, err := s.usage(ctx, a.TenantID, connectionID)
	if err != nil {
		return nil, err
	}
	own, err := s.d.Store.Connections(ctx, a.TenantID)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(own.Connections, func(c identityprovider.OwnConnection) bool { return c.ID == connectionID })
	if i < 0 {
		return nil, identityprovider.ErrNotFound
	}
	ends, err := s.d.Store.EndsSession(ctx, a.TenantID, connectionID, a.SessionID)
	if err != nil {
		return nil, err
	}
	return &Removal{
		Provider: own.Connections[i].Provider, CanSignIn: u.CanSignIn, Members: u.Members,
		MayLoseAccess: u.MayLoseAccess, EndsOwnSession: ends,
	}, nil
}

// Disconnect removes connectionID for good and ends the sessions opened
// through it. It works while the sign-in is locked.
func (s *Service) Disconnect(ctx context.Context, a Actor, connectionID shared.ID, proof authapp.StepUpProof, actx auditapp.AuditContext) (*Disconnected, error) {
	if !a.Owner {
		return nil, ErrOwnerOnly
	}
	if err := s.allowedByPlatform(ctx); err != nil {
		return nil, err
	}
	d := identityprovider.Disconnection{TenantID: a.TenantID, ConnectionID: connectionID, ActorID: a.UserID}
	d.SocialGoogle, d.SocialMicrosoft, d.SocialGitHub = s.social()
	// Everything that refuses anyway refuses before a code is spent.
	if err := s.d.Store.Check(ctx, d); err != nil {
		if errors.Is(err, organizationsetup.ErrSetByPlatform) {
			return nil, ErrSetByPlatform
		}
		return nil, err
	}
	method, err := s.typedProof(ctx, a, proof, actx)
	if err != nil {
		return nil, err
	}
	removed, err := s.d.Store.Disconnect(ctx, d)
	if errors.Is(err, organizationsetup.ErrSetByPlatform) {
		return nil, ErrSetByPlatform
	}
	if err != nil {
		return nil, err
	}

	// The connection is gone: a request that ends now still cuts and records.
	ctx = context.WithoutCancel(ctx)
	out := &Disconnected{}
	ids := make([]string, 0, len(removed.Sessions))
	people := map[string]struct{}{}
	for _, x := range removed.Sessions {
		ids = append(ids, x.ID)
		people[x.UserID] = struct{}{}
		out.OwnSessionEnded = out.OwnSessionEnded || x.ID == a.SessionID
	}
	out.SignedOut = len(people)
	if s.d.Sessions != nil {
		s.d.Sessions.SessionsRevoked(ctx, ids)
	}
	if s.d.Sockets != nil {
		s.d.Sockets.RevokeOrganization(ctx, a.TenantID.String())
	}
	s.record(ctx, a, connectionID, removed, len(people), method, actx)
	if s.d.Owners != nil {
		s.d.Owners.ConnectionChanged(ctx, authapp.ConnectionChange{
			TenantID: a.TenantID, Action: authapp.ConnectionRemoved, Provider: removed.Provider, Name: removed.Name,
			ActorID: a.UserID, ActorEmail: actx.ActorEmail,
		})
	}
	return out, nil
}

// typedProof checks what the person typed: an authenticator code that counts
// in this organization, or the password of an account without one. A recent sign-in at a provider never
// counts, whatever the organization's policy.
func (s *Service) typedProof(ctx context.Context, a Actor, proof authapp.StepUpProof, actx auditapp.AuditContext) (authapp.StepUpMethod, error) {
	method, err := s.d.Proofs.StepUpMethodFor(ctx, a.UserID.String(), a.TenantID.String())
	if err != nil {
		return method, err
	}
	if method != authapp.StepUpTOTP && method != authapp.StepUpPassword {
		return method, authapp.ErrStepUpUnavailable
	}
	// The organization acted on: its authenticator is the one that counts.
	actx.TenantID = a.TenantID.String()
	_, err = s.d.Proofs.StepUp(ctx, actx, a.UserID.String(), a.SessionID, proof)
	return method, err
}

func (s *Service) record(ctx context.Context, a Actor, connectionID shared.ID, removed identityprovider.Disconnected, people int,
	method authapp.StepUpMethod, actx auditapp.AuditContext) {
	if s.d.OrganizationLog == nil {
		return
	}
	actx.TenantID = a.TenantID.String()
	event := auditapp.NewSuccessEvent(auditdom.ActionSSOIdentityProviderDeleted, auditdom.ResourceTypeIdentityProvider, connectionID.String()).
		WithResourceName(removed.Name).
		WithSeverity(auditdom.SeverityCritical).
		WithMessage("An owner disconnected a sign-in connection").
		WithMetadata("provider", removed.Provider).
		WithMetadata("sessions_ended", len(removed.Sessions)).
		WithMetadata("people_signed_out", people).
		WithMetadata("proof", string(method))
	if err := s.d.OrganizationLog.LogEvent(ctx, actx, event); err != nil {
		s.log.Error("record a disconnected sign-in connection", "tenant_id", a.TenantID.String(), "error", logger.SanitizeError(err))
	}
}
