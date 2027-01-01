package mcpoauth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Connected applications (RFC-062 §12): what a person, an organization
// administrator and a platform administrator see and revoke.

// ConnectionView is one connection as the pages show it.
type ConnectionView struct {
	ID         string
	ClientName string
	ClientID   string
	ClientKind mcpoauth.ClientKind
	ClientHost string
	UserID     string
	UserName   string
	UserEmail  string
	Scopes     []mcpoauth.Scope
	CreatedAt  time.Time
	LastUsedAt *time.Time
	LastUsedIP string
	ExpiresAt  time.Time
	// FullData: the connection reads all organization data now.
	FullData bool
	// FollowsPerson: the connection reads what its person may read; false
	// for one that reads only the data given to them directly.
	FollowsPerson bool
	// FindingDetails: the connection reads the details of findings now.
	FindingDetails bool
	// Flow: "device" for a connection a terminal made with a user code.
	Flow mcpoauth.Flow
	// AsksFirst: the application asks its person before each change.
	AsksFirst bool
}

// ErrConnectionsUnavailable means the service was built without the
// connections store.
var ErrConnectionsUnavailable = errors.New("mcp connections are not available")

func (s *Service) connectionStore() (mcpoauth.ConnectionRepository, error) {
	if s.connections == nil {
		return nil, ErrConnectionsUnavailable
	}
	return s.connections, nil
}

// Reach is what an application the person connects would read.
type Reach struct {
	// Assets of the person's teams and those they own; nil when not known.
	Assets *int
	// FullData: the person's role lets them allow all organization data
	// when they sign in.
	FullData bool
}

// MyReach returns what a new connection of the person would read in the
// tenant. It answers for the caller only, never for a person named in a
// request.
func (s *Service) MyReach(ctx context.Context, tenantID, userID shared.ID) (Reach, error) {
	out := Reach{FullData: s.holdsFullDataNow(ctx, tenantID, userID)}
	if s.reach == nil {
		return out, nil
	}
	counts, err := s.reach.CountKeyAssets(ctx, tenantID, []shared.ID{userID})
	if err != nil {
		return Reach{}, fmt.Errorf("count the assets a connection reads: %w", err)
	}
	n := counts[userID]
	out.Assets = &n
	return out, nil
}

// unreceivedFor is how long a sign-in that never arrived is worth a word.
const unreceivedFor = time.Hour

// LastUnreceived returns the newest sign-in the person allowed in the
// organization that the application never collected, nil when there is none. It
// answers for the caller only, never for a person named in a request.
func (s *Service) LastUnreceived(ctx context.Context, tenantID, userID shared.ID) (*mcpoauth.Unreceived, error) {
	store, err := s.connectionStore()
	if err != nil {
		return nil, err
	}
	now := s.now()
	return store.LastUnreceived(ctx, tenantID, userID, now.Add(-unreceivedFor), now)
}

// ListConnections returns the organization's active connections; only the
// caller's own when userID is set.
func (s *Service) ListConnections(ctx context.Context, tenantID shared.ID, userID *shared.ID) ([]ConnectionView, error) {
	store, err := s.connectionStore()
	if err != nil {
		return nil, err
	}
	list, err := store.ListConnections(ctx, tenantID, userID, s.now())
	if err != nil {
		return nil, err
	}
	// An unreadable policy sends no details either, and nothing runs at once.
	pol, err := s.policy(ctx, tenantID)
	if err != nil {
		s.log.Warn("mcp oauth: read policy for the connections", "error", err.Error())
	}
	roles := map[shared.ID]bool{}
	wide := func(userID shared.ID) bool {
		v, ok := roles[userID]
		if !ok {
			v = s.holdsFullDataNow(ctx, tenantID, userID)
			roles[userID] = v
		}
		return v
	}
	out := make([]ConnectionView, 0, len(list))
	for _, c := range list {
		g := c.Grant
		out = append(out, ConnectionView{
			ID: g.ID.String(), ClientName: g.Client.Name, ClientID: g.Client.ClientID, ClientKind: g.Client.Kind,
			ClientHost: clientHost(g.Client), UserID: g.UserID.String(), UserName: c.UserName, UserEmail: c.UserEmail,
			Scopes: g.Scopes, CreatedAt: g.CreatedAt, LastUsedAt: g.LastUsedAt, LastUsedIP: g.LastUsedIP, ExpiresAt: g.ExpiresAt,
			FullData:       g.ReadsAsPerson() && wide(g.UserID),
			FollowsPerson:  g.ReadsAsPerson(),
			FindingDetails: err == nil && s.detailsAccess(pol, g.Client, tenantID, g.Flow, g.FindingDetails) == DetailsAllowed,
			Flow:           g.Flow, AsksFirst: g.AsksFirst(),
		})
	}
	return out, nil
}

// ToReconnect names the person's applications that work on findings for them
// only once they are connected again: they have neither ScopeFindingsWork nor
// ScopeWrite, the organization allows one of them, and the person may do some
// of what it stands for. Sorted, each name once.
func (s *Service) ToReconnect(ctx context.Context, tenantID, userID shared.ID) ([]string, error) {
	store, err := s.connectionStore()
	if err != nil {
		return nil, err
	}
	pol, err := s.policy(ctx, tenantID)
	if err != nil || pol.Disabled || !allowsScope(pol, mcpoauth.ScopeFindingsWork) && !allowsScope(pol, mcpoauth.ScopeWrite) {
		return nil, err
	}
	list, err := store.ListConnections(ctx, tenantID, &userID, s.now())
	if err != nil || len(list) == 0 {
		return nil, err
	}
	all, held, err := s.permissions.HeldPermissions(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	if !all && !slices.ContainsFunc(mcpoauth.Permissions([]mcpoauth.Scope{mcpoauth.ScopeFindingsWork}), func(p string) bool { return slices.Contains(held, p) }) {
		return nil, nil
	}
	works := map[string]bool{}
	for _, c := range list {
		g := c.Grant
		works[g.Client.Name] = works[g.Client.Name] || slices.Contains(g.Scopes, mcpoauth.ScopeFindingsWork) || slices.Contains(g.Scopes, mcpoauth.ScopeWrite)
	}
	var out []string
	for name, does := range works {
		if !does {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, nil
}

// RevokeConnection ends a connection. A person may end only their own
// (asAdmin false); an organization administrator any in the organization.
// Another person's connection, or another organization's, is not found.
func (s *Service) RevokeConnection(ctx context.Context, tenantID, grantID, actorID shared.ID, asAdmin bool, actor Actor) error {
	store, err := s.connectionStore()
	if err != nil {
		return err
	}
	g, err := store.GetGrant(ctx, tenantID, grantID)
	if err != nil {
		return err
	}
	if !asAdmin && g.UserID != actorID {
		return mcpoauth.ErrNotFound
	}
	if g.RevokedAt != nil {
		return nil
	}
	reason := mcpoauth.RevokedByUser
	if asAdmin && g.UserID != actorID {
		reason = mcpoauth.RevokedByAdmin
	}
	now := s.now()
	if err := s.repo.RevokeGrant(ctx, tenantID, g.ID, reason, now); err != nil {
		return fmt.Errorf("revoke connection: %w", err)
	}
	s.logAudit(ctx, tenantID.String(), actorID.String(), actor,
		auditapp.NewSuccessEvent(auditdom.ActionMCPGrantRevoked, auditdom.ResourceTypeMCPGrant, g.ID.String()).
			WithResourceName(g.Client.Name).
			WithMessage("MCP connection to "+g.Client.Name+" revoked").
			WithMetadata("client_id", g.Client.ClientID).
			WithMetadata("user_id", g.UserID.String()).
			WithMetadata("reason", reason))
	return nil
}

// ErrNothingToWiden: the person sees no more than what is given to them
// directly, so there is nothing to let a connection read.
var ErrNothingToWiden = fmt.Errorf("%w: you already read only the data given to you directly", shared.ErrConflict)

// WidenConnection lets a connection made before it could follow its person
// read what they may read. Only the person themselves, never an administrator
// for another, with a fresh step-up, and audited.
func (s *Service) WidenConnection(ctx context.Context, tenantID, grantID, actorID shared.ID, actor Actor) error {
	store, err := s.connectionStore()
	if err != nil {
		return err
	}
	g, err := store.GetGrant(ctx, tenantID, grantID)
	if err != nil {
		return err
	}
	if g.UserID != actorID || g.RevokedAt != nil || !g.ExpiresAt.After(s.now()) {
		return mcpoauth.ErrNotFound
	}
	if g.ReadsAsPerson() {
		return nil
	}
	if !s.holdsFullDataNow(ctx, tenantID, actorID) {
		return ErrNothingToWiden
	}
	if err := s.stepUpForReach(ctx, tenantID, actorID); err != nil {
		return err
	}
	changed, err := s.repo.SetGrantFollowsPerson(ctx, tenantID, g.ID)
	if err != nil {
		return fmt.Errorf("widen connection: %w", err)
	}
	if !changed {
		return nil
	}
	s.logAudit(ctx, tenantID.String(), actorID.String(), actor,
		auditapp.NewSuccessEvent(auditdom.ActionMCPReachWidened, auditdom.ResourceTypeMCPGrant, g.ID.String()).
			WithResourceName(g.Client.Name).
			WithMessage("MCP connection to "+g.Client.Name+" now reads what its person may read").
			WithMetadata("client_id", g.Client.ClientID).
			WithMetadata("client_host", clientHost(g.Client)).
			WithMetadata("user_id", g.UserID.String()))
	return nil
}

// ScopeConnection turns a connection that may read all organization data
// back into one that reads only its person's own data scope; the tokens stay
// valid. A person may change only their own (asAdmin false); an organization
// administrator any in the organization. Another person's connection, or
// another organization's, is not found. Narrowing needs no step-up.
func (s *Service) ScopeConnection(ctx context.Context, tenantID, grantID, actorID shared.ID, asAdmin bool, actor Actor) error {
	store, err := s.connectionStore()
	if err != nil {
		return err
	}
	g, err := store.GetGrant(ctx, tenantID, grantID)
	if err != nil {
		return err
	}
	if !asAdmin && g.UserID != actorID {
		return mcpoauth.ErrNotFound
	}
	return s.downgradeGrant(ctx, g, actorID, "user", actor)
}

// CommentWay is what the organization lets an application do with a comment:
// the limit of what a person decides for one connection.
func (s *Service) CommentWay(ctx context.Context, tenantID shared.ID) (aiact.Way, error) {
	p, err := s.policy(ctx, tenantID)
	if err != nil {
		return aiact.WayNever, err
	}
	return aiact.Decide(p.AIActs(), string(permission.FindingsComment)), nil
}

// ChangeRule is what the organization does with a change.
func (s *Service) ChangeRule(ctx context.Context, tenantID shared.ID) (aiact.ChangeRule, error) {
	p, err := s.policy(ctx, tenantID)
	if err != nil {
		return aiact.ChangesNever, err
	}
	return p.AIActs().ChangeRule(), nil
}

// SetAskFirst stores whether an application asks its person before each
// change (docs/specs/ai-acts.md, R11a). Only the person of the connection
// may decide it: for everybody else, administrators included, and for an
// ended connection it is not found.
func (s *Service) SetAskFirst(ctx context.Context, tenantID, grantID, actorID shared.ID, ask bool, actor Actor) error {
	store, err := s.connectionStore()
	if err != nil {
		return err
	}
	g, err := store.GetGrant(ctx, tenantID, grantID)
	if err != nil {
		return err
	}
	now := s.now()
	if g.UserID != actorID || g.RevokedAt != nil || !now.Before(g.ExpiresAt) {
		return mcpoauth.ErrNotFound
	}
	changed, err := s.repo.SetGrantAskFirst(ctx, tenantID, actorID, g.ID, ask, now)
	if err != nil {
		return fmt.Errorf("set ask first: %w", err)
	}
	if !changed {
		return nil
	}
	askedBefore := g.AsksFirst()
	msg := g.Client.Name + " no longer asks before each change"
	if ask {
		msg = g.Client.Name + " asks before each change"
	}
	s.logAudit(ctx, tenantID.String(), actorID.String(), actor,
		auditapp.NewSuccessEvent(auditdom.ActionMCPAskFirstChanged, auditdom.ResourceTypeMCPGrant, g.ID.String()).
			WithResourceName(g.Client.Name).
			WithMessage(msg).
			WithMetadata("client_id", g.Client.ClientID).
			WithMetadata("user_id", g.UserID.String()).
			WithMetadata("asked_before", askedBefore).
			WithMetadata("ask_first", ask))
	return nil
}

// downgradeGrant sets a full-data grant back to scoped and audits it. A grant
// that is not full-data is left alone.
func (s *Service) downgradeGrant(ctx context.Context, g *mcpoauth.Grant, actorID shared.ID, reason string, actor Actor) error {
	if !g.ReadsAsPerson() || g.RevokedAt != nil {
		return nil
	}
	changed, err := s.repo.SetGrantScoped(ctx, g.TenantID, g.ID)
	if err != nil {
		return fmt.Errorf("scope connection: %w", err)
	}
	if !changed {
		return nil
	}
	s.logAudit(ctx, g.TenantID.String(), actorID.String(), actor,
		auditapp.NewSuccessEvent(auditdom.ActionMCPFullDataRemoved, auditdom.ResourceTypeMCPGrant, g.ID.String()).
			WithResourceName(g.Client.Name).
			WithMessage("MCP connection to "+g.Client.Name+" no longer reads all organization data").
			WithMetadata("client_id", g.Client.ClientID).
			WithMetadata("client_host", clientHost(g.Client)).
			WithMetadata("user_id", g.UserID.String()).
			WithMetadata("reason", reason))
	return nil
}

// RevokeUserGrants ends every connected application of one person in every
// organization, after a credential change (password reset or change, sign-out
// everywhere). It touches only that user and returns how many connections
// ended. No per-organization audit event is written here: the credential
// change itself is audited, and this logs the count.
//
// Connections approved before the change are refused without this clean-up;
// it withdraws open approvals and removes tokens. A failure is tried again,
// then audited and returned.
func (s *Service) RevokeUserGrants(ctx context.Context, userID shared.ID) (int, error) {
	n, err := s.repo.RevokeGrantsByUser(ctx, userID, mcpoauth.RevokedCredentials, s.now())
	for wait := revokeRetryWait; err != nil && wait <= revokeRetryWait<<(revokeTries-2); wait *= 2 {
		s.log.Warn("mcp oauth: revoke user grants, trying again", "user_id", userID.String(), "error", err.Error())
		select {
		case <-ctx.Done():
			return 0, s.revokeUserFailed(ctx, userID, err)
		case <-time.After(wait):
		}
		n, err = s.repo.RevokeGrantsByUser(ctx, userID, mcpoauth.RevokedCredentials, s.now())
	}
	if err != nil {
		return 0, s.revokeUserFailed(ctx, userID, err)
	}
	if n > 0 {
		s.log.Info("mcp oauth: connected applications revoked after a credential change",
			"user_id", userID.String(), "grants", n)
	}
	return n, nil
}

const (
	revokeTries     = 4
	revokeRetryWait = 50 * time.Millisecond
)

func (s *Service) revokeUserFailed(ctx context.Context, userID shared.ID, err error) error {
	s.log.Error("mcp oauth: revoke user grants", "user_id", userID.String(), "error", err.Error())
	s.logAudit(context.WithoutCancel(ctx), "", userID.String(), Actor{},
		auditapp.NewFailureEvent(auditdom.ActionMCPGrantRevoked, auditdom.ResourceTypeUser, userID.String(), nil).
			WithSeverity(auditdom.SeverityHigh).
			WithMessage("Connected applications could not be ended after a credential change"))
	return fmt.Errorf("end connected applications: %w", err)
}

// ListAllClients lists one page of clients with usage counts, and the total
// matching the filter. Platform admin console only (console session); no
// tenant data.
func (s *Service) ListAllClients(ctx context.Context, f mcpoauth.ClientFilter, limit, offset int) ([]mcpoauth.ClientUsage, int, error) {
	store, err := s.connectionStore()
	if err != nil {
		return nil, 0, err
	}
	return store.ListClientsForPlatform(ctx, f, limit, offset, s.now())
}

// SetClientBlocked blocks or unblocks a client everywhere. The
// console's audit middleware records who did it.
func (s *Service) SetClientBlocked(ctx context.Context, clientRef shared.ID, blocked bool) error {
	store, err := s.connectionStore()
	if err != nil {
		return err
	}
	return store.SetClientBlockedForPlatform(ctx, clientRef, blocked, s.now())
}

// ClientHost is the host of a metadata-document client ("" otherwise).
func ClientHost(c mcpoauth.Client) string { return clientHost(c) }
