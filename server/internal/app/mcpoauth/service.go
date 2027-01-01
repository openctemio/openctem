// Package mcpoauth is the OAuth 2.1 authorization server of the MCP
// endpoint: authorization requests, consent, the token and revocation
// endpoints, and the check every MCP request's access token goes through.
//
// Design: docs/rfcs/RFC-062-mcp-authorization.md.
package mcpoauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/dpop"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// MembershipChecker reports whether a user is an active member of a tenant
// with an active account (apikey.NewMembershipChecker).
type MembershipChecker interface {
	IsActiveMember(ctx context.Context, tenantID, userID shared.ID) (bool, error)
}

// AIAccess answers how far a person may use AI now (the list of who can use AI).
type AIAccess interface {
	LevelOf(ctx context.Context, tenant, person shared.ID) (aiaccess.Level, error)
}

// HolderPermissions returns what a user holds in a tenant now; all=true for
// an owner or administrator (apikey.NewHolderPermissions).
type HolderPermissions interface {
	HeldPermissions(ctx context.Context, tenantID, userID shared.ID) (all bool, perms []string, err error)
}

// SecondFactor applies an organization's two-factor rule to connections, as
// the sign-in applies it to sessions (auth.AuthService).
type SecondFactor interface {
	// SessionProof says what the approving session proved (mfa.Proof…).
	SessionProof(ctx context.Context, userID, tenantID shared.ID, sessionID string) (string, error)
	// ConnectionAllowed reports whether a connection approved with proof
	// meets the rule now.
	ConnectionAllowed(ctx context.Context, userID, tenantID shared.ID, proof string) (bool, error)
}

// FullDataChecker reports whether a user holds, in a tenant, a role with full
// organization data access: the system Owner and Administrator roles and any
// role with has_full_data_access (postgres.DataScopeRepository). Without it
// no connection can be given, or keep, full data access.
type FullDataChecker interface {
	HasFullDataRole(ctx context.Context, tenantID, userID shared.ID) (bool, error)
}

// ReachCounter counts, per user, the assets of the tenant a connection of that
// user reads without full data access (postgres.DataScopeRepository). A user
// without any has no entry.
type ReachCounter interface {
	CountKeyAssets(ctx context.Context, tenantID shared.ID, userIDs []shared.ID) (map[shared.ID]int, error)
}

// AuditLogger is the slice of the audit service the authorization server
// writes to.
type AuditLogger interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Service is the authorization server.
type Service struct {
	repo          mcpoauth.Repository
	endpoints     mcpoauth.Endpoints
	pepper        string
	oldPeppers    []string
	fetcher       MetadataFetcher
	members       MembershipChecker
	permissions   HolderPermissions
	permissionsDB HolderPermissions
	aiAccess      AIAccess
	fullData      FullDataChecker
	roles         TeamRoles
	reach         ReachCounter
	factor        SecondFactor
	refusals      recentRefusals
	stepUp        shared.RecentAuthGate
	work          WorkAgreements
	policies      PolicyReader
	connections   mcpoauth.ConnectionRepository
	clients       mcpoauth.ClientRepository
	replay        ReplayCache
	confirmations mcpoauth.ConfirmationRepository
	// accessRequests, policyWriter and notifier run access requests;
	// optional.
	accessRequests mcpoauth.AccessRequestRepository
	policyWriter   PolicyWriter
	notifier       InAppNotifier
	dcrEnabled     bool
	trustedHosts   []string
	audit          AuditLogger
	log            *logger.Logger
	now            func() time.Time
	// shipped are the copies of documents this release carries; reads and
	// unread keep the publishers from being asked too often.
	shipped map[string]*mcpoauth.Client
	reads   singleflight.Group
	unread  unreadPublishers
}

// Config wires the service.
type Config struct {
	Repository  mcpoauth.Repository
	Endpoints   mcpoauth.Endpoints
	Pepper      string
	OldPeppers  []string
	Fetcher     MetadataFetcher
	Members     MembershipChecker
	Permissions HolderPermissions
	// PermissionsDB reads the same from the database, past any cache: a change
	// that a person presses rests on it. Without it nothing can be pressed.
	PermissionsDB HolderPermissions
	// AIAccess is the list of who can use AI; without it
	// MayHaveWorkTaken is an error.
	AIAccess AIAccess
	// FullData says whose role reads all organization data; a connection
	// that follows its person then does too. nil keeps every connection on
	// the data given to the person directly.
	FullData FullDataChecker
	// Roles reads the person's team role, for the reach of an owner or
	// administrator.
	Roles TeamRoles
	// Reach counts the assets a connection of a person reads, shown before
	// they connect; optional.
	Reach ReachCounter
	// Connections lists and manages connections (RFC-062 §12); optional.
	Connections mcpoauth.ConnectionRepository
	// Clients manages registered clients and the purge (RFC-062 §5).
	Clients mcpoauth.ClientRepository
	// Replay remembers DPoP proof ids; without it DPoP proofs are refused.
	Replay ReplayCache
	// Confirmations stores write-action confirmations (RFC-062 §10);
	// without it write tools cannot run.
	Confirmations mcpoauth.ConfirmationRepository
	// AccessRequests stores members' requests to approve a publisher;
	// PolicyWriter applies an approval; Notifier tells administrators and
	// requesters. Without AccessRequests members cannot request access;
	// without PolicyWriter nobody can approve.
	AccessRequests mcpoauth.AccessRequestRepository
	PolicyWriter   PolicyWriter
	Notifier       InAppNotifier
	// DynamicRegistration turns POST /oauth/register on
	// (MCP_OAUTH_DCR_ENABLED). Deprecated by MCP; off by default.
	DynamicRegistration bool
	// Policies reads the organization MCP policy (RFC-062 §8); nil applies
	// the defaults.
	Policies PolicyReader
	// SecondFactor applies the organization's two-factor rule to
	// connections. Without it they are not asked for one.
	SecondFactor SecondFactor
	// TrustedClientHosts are metadata-document hosts the platform vouches
	// for (MCP_OAUTH_TRUSTED_CLIENT_HOSTS).
	TrustedClientHosts []string
	Audit              AuditLogger
	Logger             *logger.Logger
}

// NewService builds the authorization server. Members and Permissions are
// required: without them no token could be checked against the user's
// current access, so the constructor refuses.
func NewService(c Config) (*Service, error) {
	if c.Repository == nil || c.Members == nil || c.Permissions == nil || c.Logger == nil {
		return nil, errors.New("mcpoauth: repository, membership, permissions and logger are required")
	}
	shipped, err := shippedDocuments()
	if err != nil {
		return nil, err
	}
	return &Service{
		shipped: shipped,
		repo:    c.Repository, endpoints: c.Endpoints, pepper: c.Pepper, oldPeppers: c.OldPeppers,
		fetcher: c.Fetcher, members: c.Members, permissions: c.Permissions, permissionsDB: c.PermissionsDB, aiAccess: c.AIAccess, fullData: c.FullData, roles: c.Roles, reach: c.Reach, factor: c.SecondFactor, audit: c.Audit,
		policies: c.Policies, trustedHosts: NormalizeTrustedHosts(c.TrustedClientHosts), connections: c.Connections,
		clients: c.Clients, dcrEnabled: c.DynamicRegistration, replay: c.Replay,
		confirmations:  c.Confirmations,
		accessRequests: c.AccessRequests, policyWriter: c.PolicyWriter, notifier: c.Notifier,
		log: c.Logger.With("service", "mcp-oauth"), now: time.Now,
	}, nil
}

// SetStepUpGate sets the step-up check an approval with full data access
// needs. Without a gate such an approval is refused (fail closed).
func (s *Service) SetStepUpGate(g shared.RecentAuthGate) { s.stepUp = g }

// Endpoints returns the public identifiers.
func (s *Service) Endpoints() mcpoauth.Endpoints { return s.endpoints }

// Actor describes who made a request, for the audit trail.
type Actor struct {
	IP        string
	UserAgent string
	RequestID string
	// SessionID is the signed-in session that approves ("" for a client).
	SessionID string
}

// OAuthError is an OAuth error response (RFC 6749 §4.1.2.1, §5.2).
type OAuthError struct {
	Code        string
	Description string
}

func (e *OAuthError) Error() string { return e.Code + ": " + e.Description }

func oauthErr(code, desc string) *OAuthError { return &OAuthError{Code: code, Description: desc} }

// --- Authorization endpoint -------------------------------------------------

// AuthorizeError is a refused authorization request. When Redirect is true
// the error goes back to the client's redirect URI; otherwise the client or
// its redirect URI could not be trusted and the error is shown as a page.
type AuthorizeError struct {
	OAuthError
	Redirect    bool
	RedirectURI string
	State       string
	// DocumentUnread: the application's document could not be read, for
	// whatever reason. The page then says what the person can do.
	DocumentUnread bool
}

var (
	pkceChallengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	pkceVerifierRe  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

const maxStateLen = 512

// StartAuthorization validates an authorization request (the query of
// GET /oauth/authorize) and stores it for the consent page. It returns the
// request id.
func (s *Service) StartAuthorization(ctx context.Context, q url.Values) (shared.ID, *AuthorizeError) {
	// RFC 6749 §3.1: parameters must not be repeated.
	for k, v := range q {
		if len(v) > 1 {
			return shared.ID{}, &AuthorizeError{OAuthError: *oauthErr("invalid_request", "parameter "+k+" repeated")}
		}
	}
	clientID := q.Get("client_id")
	resolved, err := s.resolveClient(ctx, clientID)
	if err != nil {
		return shared.ID{}, &AuthorizeError{OAuthError: *oauthErr("invalid_client", "unknown or unusable client"), DocumentUnread: errors.Is(err, errDocumentUnread)}
	}
	client := resolved.client
	redirectURI := q.Get("redirect_uri")
	if !mcpoauth.MatchRedirectURI(client.RedirectURIs, redirectURI) {
		return shared.ID{}, &AuthorizeError{OAuthError: *oauthErr("invalid_request", "redirect_uri is not registered for this client")}
	}
	state := q.Get("state")
	// No person has seen the request yet: an error sends the browser only to
	// an application someone vouches for.
	fail := func(code, desc string) (shared.ID, *AuthorizeError) {
		return shared.ID{}, &AuthorizeError{OAuthError: *oauthErr(code, desc), Redirect: s.platformVouches(*client), RedirectURI: redirectURI, State: state}
	}
	// Checked when access is asked for, so existing connections keep working.
	if s.nameRefused(client) {
		return fail("unauthorized_client", "the application's name is reserved for the platform")
	}
	if len(state) > maxStateLen {
		return fail("invalid_request", "state too long")
	}
	if q.Get("response_type") != "code" {
		return fail("unsupported_response_type", "only response_type=code is supported")
	}
	if m := q.Get("code_challenge_method"); m != "S256" {
		return fail("invalid_request", "code_challenge_method must be S256")
	}
	if !pkceChallengeRe.MatchString(q.Get("code_challenge")) {
		return fail("invalid_request", "code_challenge must be an S256 challenge")
	}
	address, ok := s.canonicalResource(q.Get("resource"))
	if !ok {
		return fail("invalid_target", s.wrongResource().Description)
	}
	if q.Get("prompt") == "none" {
		return fail("consent_required", "consent is required")
	}
	// offline_access asks for a refresh token, which every connection gets:
	// dropped, not refused.
	asked := slices.DeleteFunc(strings.Fields(q.Get("scope")), func(s string) bool { return s == "offline_access" })
	scopes, perr := mcpoauth.ParseScopes(strings.Join(asked, " "))
	if perr != nil {
		return fail("invalid_scope", "unknown scope")
	}
	if len(scopes) == 0 {
		scopes = mcpoauth.OfferedScopes()
	}
	now := s.now()
	req := &mcpoauth.AuthRequest{
		ID:            shared.NewID(),
		Client:        *client,
		ClientPending: resolved.pending,
		Document:      resolved.document,
		RedirectURI:   redirectURI,
		State:         state,
		CodeChallenge: q.Get("code_challenge"),
		Resource:      address,
		Scopes:        scopes,
		Status:        mcpoauth.RequestPending,
		CreatedAt:     now,
		ExpiresAt:     now.Add(mcpoauth.RequestTTL),
	}
	if err := s.repo.CreateRequest(ctx, req); err != nil {
		s.log.Error("mcp oauth: store authorization request", "error", err.Error())
		return fail("server_error", "try again")
	}
	return req.ID, nil
}

// addressOf returns the canonical URI of one MCP address: the shared one for
// nil, the organization's own otherwise.
func (s *Service) addressOf(org *shared.ID) string {
	if org == nil {
		return s.endpoints.Resource
	}
	return s.endpoints.ResourceFor(*org)
}

// canonicalResource returns the canonical URI of the MCP address r names.
func (s *Service) canonicalResource(r string) (string, bool) {
	org, ok := s.endpoints.ParseResource(r)
	if !ok {
		return "", false
	}
	return s.addressOf(org), true
}

// wrongResource is the refusal of a resource parameter that names no MCP
// address.
func (s *Service) wrongResource() *OAuthError {
	return oauthErr("invalid_target", "resource must be "+s.endpoints.Resource+" or an organization's own address under it")
}

// otherResource is the refusal of a token request naming another address than
// the one its authorization was given for.
func otherResource() *OAuthError {
	return oauthErr("invalid_target", "resource is not the one this authorization was given for")
}

// grantAddressValid: the grant's resource is an address of this server, and an
// own address belongs to the grant's organization.
func (s *Service) grantAddressValid(g *mcpoauth.Grant) bool {
	org, ok := s.endpoints.ParseResource(g.Resource)
	return ok && g.Resource == s.addressOf(org) && (org == nil || *org == g.TenantID)
}

// addressKind names a stored resource in audit records.
func (s *Service) addressKind(resource string) string {
	if resource == s.endpoints.Resource {
		return "shared"
	}
	return "own"
}

// claimInOrganization claims a consent request for the person, in the session's
// organization. A request made at an organization's own address can only be
// read and decided there.
//
// SECURITY: the refusal is the same for another organization of the person, one
// they are not in and one that does not exist, and names none.
func (s *Service) claimInOrganization(ctx context.Context, requestID, userID, tenantID shared.ID, now time.Time) (*mcpoauth.AuthRequest, error) {
	req, err := s.repo.ClaimRequest(ctx, requestID, userID, now)
	if err != nil {
		return nil, ErrConsentUnavailable
	}
	org, ok := s.endpoints.ParseResource(req.Resource)
	if !ok {
		return nil, ErrConsentUnavailable
	}
	if org != nil && *org != tenantID {
		return nil, ErrOrganizationAddress
	}
	return req, nil
}

// RequestOrganization returns the organization whose own address a claimed
// request was made at; nil for the shared address. The person was given that
// address, so its id is nothing new to them.
func (s *Service) RequestOrganization(ctx context.Context, requestID, userID shared.ID) *shared.ID {
	req, err := s.repo.ClaimRequest(ctx, requestID, userID, s.now())
	if err != nil {
		return nil
	}
	org, _ := s.endpoints.ParseResource(req.Resource)
	return org
}

// AuthorizeErrorRedirect builds the redirect URL carrying an authorization
// error back to the client, with the issuer (RFC 9207).
func (s *Service) AuthorizeErrorRedirect(e *AuthorizeError) string {
	return withQuery(e.RedirectURI, map[string]string{
		"error": e.Code, "error_description": e.Description, "state": e.State, "iss": s.endpoints.Issuer,
	})
}

// --- Consent ---------------------------------------------------------------

// ScopeView is one requested scope as the consent page shows it.
type ScopeView struct {
	Scope mcpoauth.Scope
	Title string
	Write bool
	// Granted is false when the person holds none of the scope's
	// permissions in the organization: the scope would give nothing.
	Granted bool
	// NotAllowed: the organization's policy does not let members grant it.
	NotAllowed bool
}

// ConsentView is what the consent page shows.
type ConsentView struct {
	RequestID   string
	ClientName  string
	ClientID    string
	ClientKind  mcpoauth.ClientKind
	ClientHost  string
	RedirectURI string
	// OrganizationFixed: the address the client was given names the organization.
	OrganizationFixed bool
	RedirectHost      string
	LoopbackOnly      bool
	// Document is where the description of the application came from, and
	// DocumentDate the day it was read or compared; empty for a registered
	// application.
	Document     mcpoauth.DocumentSource
	DocumentDate time.Time
	// Verified: registered by the organization or the platform, or
	// published on a host the organization or the platform lists.
	Verified bool
	// Blocked is why the organization's policy refuses the application
	// (BlockedMCPDisabled, BlockedClientNotFound), or "".
	Blocked string
	// Requestable: the application is blocked only because its publisher
	// is not approved, and members may ask for it.
	Requestable bool
	// CanAllow: the caller may approve the publisher right here.
	CanAllow bool
	// AccessRequested: a request for the publisher is already waiting.
	AccessRequested bool
	Scopes          []ScopeView
	// FullDataAvailable is always false: there is no separate choice.
	FullDataAvailable bool
	// Reach says how the connection will read: always ReachFollowsPerson.
	Reach string
	// ReadsAllData: the person's role reads all organization data now, so
	// the connection will too.
	ReadsAllData bool
	// FindingDetailsAvailable: the organization lets this application read
	// the details of findings when the person allows it here.
	FindingDetailsAvailable bool
	// FindingDetailsUnavailable: why they cannot be, though the organization
	// has them on; empty otherwise.
	FindingDetailsUnavailable DetailsAccess
	// WideReadAvailable: "Read for you" can be left out here, and WideRead is
	// how that choice starts.
	WideReadAvailable bool
	WideRead          bool
	// AccessLevels are the person's choices of how much the application may
	// do, and AccessLevel is where the choice starts; both empty when there is
	// nothing to choose.
	AccessLevels []AccessLevelView
	AccessLevel  AccessLevel
	// Work is the work the person could give the application, with what is
	// ticked; nil when they cannot give it any.
	Work      *aiagentwork.Connection
	ExpiresAt time.Time
	// Changes is what the organization does with a change: aiact.ChangeRule.
	Changes aiact.ChangeRule
	// AsksAlready: the person's last connection of the application asks before
	// each change. The page starts with that box ticked.
	AsksAlready bool
	// Device flow: a terminal asked with a user code. The page shows where
	// the request came from and when, and never calls the client verified.
	Flow               mcpoauth.Flow
	RequesterIP        string
	RequesterUserAgent string
	RequestedAt        time.Time
}

// ErrConsentUnavailable is any consent request that cannot be acted on:
// unknown, expired, already decided, or opened by someone else. One error,
// so a request id cannot be probed.
var ErrConsentUnavailable = fmt.Errorf("%w: authorization request not available", shared.ErrNotFound)

// ErrOrganizationAddress: the request was made at another organization's own
// address than the one the session works in.
var ErrOrganizationAddress = errors.New("the address belongs to another organization")

// ErrNothingToGrant means the person holds none of the requested access in
// the organization.
var ErrNothingToGrant = fmt.Errorf("%w: you have none of the access this application asks for in this organization", shared.ErrForbidden)

// ConsentRequest claims the request for the signed-in user and returns what
// the consent page shows for the organization the session works in.
func (s *Service) ConsentRequest(ctx context.Context, requestID, userID, tenantID shared.ID) (*ConsentView, error) {
	req, err := s.claimInOrganization(ctx, requestID, userID, tenantID, s.now())
	if err != nil {
		return nil, err
	}
	if req.Client.BlockedAt != nil {
		return nil, ErrConsentUnavailable
	}
	all, held, err := s.permissions.HeldPermissions(ctx, tenantID, userID)
	if err != nil {
		return nil, fmt.Errorf("read permissions: %w", err)
	}
	pol, err := s.policy(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("read mcp policy: %w", err)
	}
	view := &ConsentView{
		RequestID:    req.ID.String(),
		ClientName:   req.Client.Name,
		ClientID:     req.Client.ClientID,
		ClientKind:   req.Client.Kind,
		ClientHost:   clientHost(req.Client),
		RedirectURI:  req.RedirectURI,
		RedirectHost: mcpoauth.RedirectHost(req.RedirectURI),
		LoopbackOnly: mcpoauth.IsLoopbackOnly([]string{req.RedirectURI}),
		ExpiresAt:    req.ExpiresAt,
		// Resource parsed by claimInOrganization.
		OrganizationFixed: req.Resource != s.endpoints.Resource,
		Verified:          s.verifiedClient(pol, req.Client, tenantID),
		Blocked:           s.blockedReason(pol, req.Client, tenantID),
	}
	if view.Document = req.Document; view.Document != "" && req.Client.FetchedAt != nil {
		view.DocumentDate = *req.Client.FetchedAt
	}
	s.consentPublisherState(ctx, view, pol, req.Client, tenantID, all, held)
	view.Changes = pol.AIActs().ChangeRule()
	if view.AsksAlready, err = s.repo.AsksFirstAlready(ctx, tenantID, userID, req.Client.ClientID); err != nil {
		return nil, err
	}
	view.Reach, view.ReadsAllData = ReachFollowsPerson, s.holdsFullData(ctx, tenantID, userID, all)
	view.FindingDetailsAvailable = !s.detailsUnder(pol, req.Client, tenantID, req.Flow).IsZero()
	view.FindingDetailsUnavailable = s.detailsUnavailable(pol, req.Client, tenantID, req.Flow)
	if req.Flow == mcpoauth.FlowDevice {
		s.deviceConsentView(view, req, pol)
	}
	if err := s.consentWork(ctx, view, pol, req.Client, userID, tenantID, all, held); err != nil {
		return nil, err
	}
	// The same rule as when the person allows it: the page never offers more or less.
	can := grantable(allowedScopes(pol, req.Scopes), false, all, held)
	for _, sc := range req.Scopes {
		if sc == mcpoauth.ScopeWorkTake {
			continue // the kinds of work ask for it
		}
		view.Scopes = append(view.Scopes, ScopeView{
			Scope: sc, Title: mcpoauth.Title(sc), Write: mcpoauth.IsWrite(sc),
			Granted:    slices.Contains(can, sc),
			NotAllowed: !allowsScope(pol, sc),
		})
	}
	if err := s.consentWideRead(ctx, view, tenantID, userID); err != nil {
		return nil, err
	}
	if levels := accessLevels(pol, req.Scopes, all, held); len(levels) > 1 {
		view.AccessLevels, view.AccessLevel = levels, startLevel(levels, view.Verified)
	}
	return view, nil
}

// clientHost is the host a person should recognize: the metadata document's
// host. Registered clients have no URL.
func clientHost(c mcpoauth.Client) string {
	if c.Kind != mcpoauth.ClientKindMetadataDocument {
		return ""
	}
	u, err := url.Parse(c.ClientID)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// Approve records the person's approval in the organization the session
// works in and returns the URL the browser goes to (the client's redirect
// URI with the code).
func (s *Service) Approve(ctx context.Context, requestID, userID, tenantID shared.ID, actor Actor) (string, error) {
	return s.ApproveChoice(ctx, requestID, userID, tenantID, Choice{}, actor)
}

// ErrFullDataStepUp means full data access cannot be approved because no
// step-up check is wired (fail closed).
var ErrFullDataStepUp = errors.New("full data access needs step-up re-authentication, which is unavailable")

// holdsFullData reports whether the user holds a full-data role in the
// tenant now (owner, administrator, or has_full_data_access). A lookup
// error, or an unwired checker, is false.
func (s *Service) holdsFullData(ctx context.Context, tenantID, userID shared.ID, all bool) bool {
	if s.fullData == nil {
		return false
	}
	if all {
		return true
	}
	ok, err := s.fullData.HasFullDataRole(ctx, tenantID, userID)
	if err != nil {
		s.log.Debug("mcp oauth: full data role lookup", "error", err.Error())
		return false
	}
	return ok
}

// holdsFullDataNow is holdsFullData for a caller that has not read the
// user's permissions yet.
func (s *Service) holdsFullDataNow(ctx context.Context, tenantID, userID shared.ID) bool {
	all, _, err := s.permissions.HeldPermissions(ctx, tenantID, userID)
	if err != nil {
		return false
	}
	return s.holdsFullData(ctx, tenantID, userID, all)
}

// grantable returns the scopes the person can give, sorted: those that stand on
// a permission they hold, and taking work when they agreed to a kind of it.
func grantable(asked []mcpoauth.Scope, takesWork, all bool, held []string) []mcpoauth.Scope {
	granted := make([]mcpoauth.Scope, 0, len(asked)+1)
	if takesWork {
		granted = append(granted, mcpoauth.ScopeWorkTake)
	}
	for _, sc := range asked {
		if sc == mcpoauth.ScopeWorkTake {
			continue // granted by the kinds of work, never by asking for it
		}
		if all || len(intersect(mcpoauth.Permissions([]mcpoauth.Scope{sc}), held)) > 0 {
			granted = append(granted, sc)
		}
	}
	slices.Sort(granted)
	return granted
}

// TeamRoles says whether the person is an active administrator (owners
// included) and an active owner of the organization.
type TeamRoles struct {
	Admin func(ctx context.Context, tenantID, userID shared.ID) (bool, error)
	Owner func(ctx context.Context, tenantID, userID shared.ID) (bool, error)
}

// teamRole reads TeamRoles; a lookup error or an unwired lookup is false.
func (s *Service) teamRole(ctx context.Context, tenantID, userID shared.ID) (admin, owner bool) {
	if s.roles.Admin != nil {
		ok, err := s.roles.Admin(ctx, tenantID, userID)
		admin = err == nil && ok
	}
	if s.roles.Owner != nil {
		ok, err := s.roles.Owner(ctx, tenantID, userID)
		owner = err == nil && ok
	}
	return admin, owner
}

// auditReachLoss records once that a connection which follows its person reads
// less since their role no longer reads all organization data. Nothing of the
// grant narrows: the reach comes back with the role.
func (s *Service) auditReachLoss(ctx context.Context, g *mcpoauth.Grant, actor Actor) {
	if !g.ReadsAsPerson() {
		return
	}
	all, _, err := s.permissions.HeldPermissions(ctx, g.TenantID, g.UserID)
	if err != nil {
		return
	}
	wide := s.holdsFullData(ctx, g.TenantID, g.UserID, all)
	if wide == g.ReachWideSeen {
		return
	}
	if err := s.repo.SetGrantReachWideSeen(ctx, g.TenantID, g.ID, wide); err != nil {
		s.log.Warn("mcp oauth: record grant reach", "error", err.Error())
		return
	}
	g.ReachWideSeen = wide
	if wide {
		return
	}
	s.logAudit(ctx, g.TenantID.String(), g.UserID.String(), actor,
		auditapp.NewSuccessEvent(auditdom.ActionMCPFullDataRemoved, auditdom.ResourceTypeMCPGrant, g.ID.String()).
			WithResourceName(g.Client.Name).
			WithMessage("MCP connection to "+g.Client.Name+" now reads only the data given to its person").
			WithMetadata("client_id", g.Client.ClientID).
			WithMetadata("reason", "role_lost"))
}

// ReachFollowsPerson: a connection reads what its person may read.
const ReachFollowsPerson = "follows_person"

// stepUpForReach asks for a fresh sign-in before a connection gets the reach
// of a person who sees all data: somebody who took an open session, or who
// sent the person their own terminal code, must not get it.
func (s *Service) stepUpForReach(ctx context.Context, tenantID, userID shared.ID) error {
	if s.stepUp == nil {
		return ErrFullDataStepUp
	}
	// The act lands in the organization of the connection, which need not be
	// the session's.
	return s.stepUp.RequireRecentAuth(stepup.ActingOn(ctx, tenantID.String()), userID.String())
}

// ApproveChoice is Approve with every choice of the consent page. The
// connection reads what the person may read, checked at every request.
func (s *Service) ApproveChoice(ctx context.Context, requestID, userID, tenantID shared.ID, choice Choice, actor Actor) (string, error) {
	ticked := choice.Work
	now := s.now()
	req, err := s.claimInOrganization(ctx, requestID, userID, tenantID, now)
	if err != nil {
		return "", err
	}
	if req.Client.BlockedAt != nil {
		return "", ErrConsentUnavailable
	}
	ok, err := s.members.IsActiveMember(ctx, tenantID, userID)
	if err != nil || !ok {
		return "", ErrConsentUnavailable
	}
	pol, err := s.policy(ctx, tenantID)
	if err != nil {
		return "", fmt.Errorf("read mcp policy: %w", err)
	}
	if s.blockedReason(pol, req.Client, tenantID) != "" {
		return "", ErrPolicy
	}
	if err := s.refuseMemberName(ctx, req.Client, tenantID); err != nil {
		return "", err
	}
	device := req.Flow == mcpoauth.FlowDevice
	if deviceRefused(pol, req.Flow) {
		return "", ErrDeviceFlowDisabled
	}
	detailsUnder, err := s.chosenDetails(choice, pol, req, tenantID)
	if err != nil {
		return "", err
	}
	// SECURITY: read before anything is written, and a failure refuses the
	// approval: a fault never switches asking off.
	askedBefore, err := s.repo.AsksFirstAlready(ctx, tenantID, userID, req.Client.ClientID)
	if err != nil {
		return "", err
	}
	askFirst := askedBefore
	if choice.AskBeforeChanges != nil {
		askFirst = *choice.AskBeforeChanges
	}
	allowed := mcpoauth.Allowed{FollowsPerson: true, FindingDetails: detailsUnder, AskFirst: askFirst}
	all, held, err := s.permissions.HeldPermissions(ctx, tenantID, userID)
	if err != nil {
		return "", fmt.Errorf("read permissions: %w", err)
	}
	takesWork, err := s.approvedWork(ctx, pol, req.Client, userID, tenantID, ticked, all, held)
	if err != nil {
		return "", err
	}
	if !choice.Level.takesWork() {
		// SECURITY: nothing but reading, whatever was agreed before. That
		// agreement stays stored for the application's other connections; kinds
		// ticked beside this level are not stored, and taking all away is.
		takesWork = false
		if len(ticked) > 0 {
			ticked = nil
		}
	}
	from, err := scopesOfLevel(pol, req.Scopes, all, held, choice.Level)
	if err != nil {
		return "", err
	}
	granted := grantable(from, takesWork, all, held)
	granted, allowed.WideRead = chosenWideRead(granted, choice.WideRead)
	if len(granted) == 0 {
		return "", ErrNothingToGrant
	}
	fullData := s.holdsFullData(ctx, tenantID, userID, all)
	if fullData || (device && choice.FindingDetails) {
		if err := s.stepUpForReach(ctx, tenantID, userID); err != nil {
			return "", err
		}
	}
	proof := ""
	if s.factor != nil {
		if proof, err = s.factor.SessionProof(ctx, userID, tenantID, actor.SessionID); err != nil {
			return "", fmt.Errorf("read what the session proved: %w", err)
		}
	}
	if req.ClientPending {
		// First approval of this document: this is where the client enters
		// the registry. A client blocked since the request started is refused.
		stored, uerr := s.repo.UpsertClient(ctx, &req.Client)
		if uerr != nil {
			return "", fmt.Errorf("store mcp client: %w", uerr)
		}
		// The store keeps a document read later than the one of this request;
		// the return address must be in that one too.
		if stored.BlockedAt != nil || !mcpoauth.MatchRedirectURI(stored.RedirectURIs, req.RedirectURI) {
			return "", ErrConsentUnavailable
		}
		req.Client = *stored
	}
	// A device request has no code: the terminal's device code redeems the
	// approval.
	code, codeHash := "", ""
	if !device {
		if code, err = randomToken(""); err != nil {
			return "", err
		}
		codeHash = s.hash(code)
	}
	if err := s.repo.ApproveRequest(ctx, req.ID, userID, tenantID, req.Client.ID, granted, allowed, proof, codeHash, now.Add(mcpoauth.CodeTTL), now); err != nil {
		return "", ErrConsentUnavailable
	}
	if ticked != nil && s.work != nil {
		// Without this record the scope gives nothing, so a failure here leaves
		// an approval that can take no work, and no code goes out.
		if err := s.work.Agree(ctx, tenantID, userID, req.Client.ID, req.Client.Name, ticked, actor); err != nil {
			return "", fmt.Errorf("store the agreement about work: %w", err)
		}
	}
	s.logAudit(ctx, tenantID.String(), userID.String(), actor,
		approvalMetadata(auditapp.NewSuccessEvent(auditdom.ActionMCPClientAuthorized, auditdom.ResourceTypeMCPGrant, req.ID.String()).
			WithResourceName(req.Client.Name).
			WithMessage("MCP client authorized: "+req.Client.Name).
			WithMetadata("client_id", req.Client.ClientID).
			WithMetadata("client_kind", string(req.Client.Kind)).
			WithMetadata("redirect_host", mcpoauth.RedirectHost(req.RedirectURI)).
			WithMetadata("scopes", mcpoauth.Join(granted)).
			WithMetadata("full_data", fullData).
			WithMetadata("finding_details", choice.FindingDetails).
			WithMetadata("ask_first", askFirst).
			WithMetadata("ask_first_before", askedBefore).
			WithMetadata("address", s.addressKind(req.Resource)), req))
	if fullData {
		s.logAudit(ctx, tenantID.String(), userID.String(), actor,
			auditapp.NewSuccessEvent(auditdom.ActionMCPFullDataAllowed, auditdom.ResourceTypeMCPGrant, req.ID.String()).
				WithResourceName(req.Client.Name).
				WithMessage("Access to all organization data allowed for "+req.Client.Name).
				WithMetadata("client_id", req.Client.ClientID).
				WithMetadata("client_host", clientHost(req.Client)).
				WithMetadata("redirect_host", mcpoauth.RedirectHost(req.RedirectURI)).
				WithMetadata("full_data", true))
	}
	s.auditDetailsChoice(ctx, choice, req, tenantID, userID, actor)
	if device {
		// Nothing to send the browser to: the terminal picks the grant up.
		return "", nil
	}
	return withQuery(req.RedirectURI, map[string]string{"code": code, "state": req.State, "iss": s.endpoints.Issuer}), nil
}

// approvalMetadata adds how the request came and where the description of the
// application came from.
func approvalMetadata(e auditapp.AuditEvent, req *mcpoauth.AuthRequest) auditapp.AuditEvent {
	if req.Document != "" {
		e = e.WithMetadata("document", string(req.Document))
	}
	return deviceAuditMetadata(e, req)
}

// Deny records the person's refusal and returns the URL the browser goes to.
func (s *Service) Deny(ctx context.Context, requestID, userID, tenantID shared.ID, actor Actor) (string, error) {
	now := s.now()
	req, err := s.claimInOrganization(ctx, requestID, userID, tenantID, now)
	if err != nil {
		return "", err
	}
	if err := s.repo.DenyRequest(ctx, req.ID, userID, now); err != nil {
		return "", ErrConsentUnavailable
	}
	s.logAudit(ctx, tenantID.String(), userID.String(), actor,
		deviceAuditMetadata(auditapp.NewSuccessEvent(auditdom.ActionMCPClientDenied, auditdom.ResourceTypeMCPGrant, req.ID.String()).
			WithResourceName(req.Client.Name).
			WithMessage("MCP client refused: "+req.Client.Name).
			WithMetadata("client_id", req.Client.ClientID), req))
	if req.Flow == mcpoauth.FlowDevice {
		return "", nil
	}
	return withQuery(req.RedirectURI, map[string]string{
		"error": "access_denied", "error_description": "the user refused", "state": req.State, "iss": s.endpoints.Issuer,
	}), nil
}

// --- Token endpoint --------------------------------------------------------

// TokenResponse is a successful token response (RFC 6749 §5.1).
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope"`
}

// Token handles POST /oauth/token for the two supported grant types.
func (s *Service) Token(ctx context.Context, form url.Values, dpopProof string, actor Actor) (*TokenResponse, *OAuthError) {
	for k, v := range form {
		if len(v) > 1 {
			return nil, oauthErr("invalid_request", "parameter "+k+" repeated")
		}
	}
	switch form.Get("grant_type") {
	case "authorization_code":
		return s.exchangeCode(ctx, form, dpopProof, actor)
	case "refresh_token":
		return s.refresh(ctx, form, dpopProof, actor)
	case mcpoauth.DeviceGrantType:
		return s.exchangeDeviceCode(ctx, form, dpopProof, actor)
	case "":
		return nil, oauthErr("invalid_request", "grant_type is required")
	default:
		return nil, oauthErr("unsupported_grant_type", "only authorization_code, refresh_token and the device code grant are supported")
	}
}

func (s *Service) exchangeCode(ctx context.Context, form url.Values, dpopProof string, actor Actor) (*TokenResponse, *OAuthError) {
	invalid := oauthErr("invalid_grant", "the authorization code is invalid, expired or was already used")
	code, verifier, clientID := form.Get("code"), form.Get("code_verifier"), form.Get("client_id")
	if code == "" || clientID == "" || !pkceVerifierRe.MatchString(verifier) {
		return nil, oauthErr("invalid_request", "code, client_id and a valid code_verifier are required")
	}
	address, ok := s.canonicalResource(form.Get("resource"))
	if !ok {
		return nil, s.wrongResource()
	}
	// A proof is checked before the code is touched: a client mistake must
	// not burn the code.
	jkt, perr := s.tokenProof(ctx, dpopProof)
	if perr != nil {
		return nil, perr
	}
	now := s.now()
	req, err := s.repo.GetApprovedCode(ctx, s.hash(code), now)
	if errors.Is(err, mcpoauth.ErrCodeReused) {
		s.revokeForCodeReuse(ctx, req, actor, now)
		return nil, invalid
	}
	if err != nil {
		return nil, invalid
	}
	// The code is used up from here on: any mismatch burns it.
	if req.Flow != mcpoauth.FlowCode || req.Client.ClientID != clientID || req.RedirectURI != form.Get("redirect_uri") ||
		req.Client.BlockedAt != nil || req.UserID == nil || req.TenantID == nil {
		return nil, s.spend(ctx, req, invalid)
	}
	if !verifyPKCE(verifier, req.CodeChallenge) {
		s.proofRefused(ctx, req.ID.String(), *req.TenantID, *req.UserID, req.ID, req.Client, "pkce", actor, now)
		return nil, s.spend(ctx, req, invalid)
	}
	// Told only to the holder of the verifier, and the code stays usable
	// for the address it was asked for.
	if address != req.Resource {
		return nil, otherResource()
	}
	return s.issueGrant(ctx, req, jkt, actor, now)
}

// spend uses the approval of a refused exchange up and returns the refusal.
// When that cannot be recorded the answer is still the refusal; the code dies
// with its short life.
func (s *Service) spend(ctx context.Context, req *mcpoauth.AuthRequest, refusal *OAuthError) *OAuthError {
	if err := s.repo.SpendRequest(ctx, req.TenantID, req.ID); err != nil {
		s.log.Error("mcp oauth: use up a refused approval", "error", err.Error())
	}
	return refusal
}

// revokeForCodeReuse answers a code or device code presented a second time:
// someone else holds a copy, so what the first presentation issued is revoked
// (RFC 9700 §4.2.4, and by analogy for device codes).
func (s *Service) revokeForCodeReuse(ctx context.Context, req *mcpoauth.AuthRequest, actor Actor, now time.Time) {
	if req.GrantID != nil && req.TenantID != nil && req.UserID != nil {
		s.revokeGrant(ctx, *req.TenantID, *req.GrantID, *req.UserID, req.Client, mcpoauth.RevokedCodeReuse, actor, now)
	}
	what := "authorization code reused"
	if req.Flow == mcpoauth.FlowDevice {
		what = "device code reused"
	}
	s.logAudit(ctx, idString(req.TenantID), idString(req.UserID), actor,
		auditapp.NewDeniedEvent(auditdom.ActionMCPCodeReused, auditdom.ResourceTypeMCPGrant, idString(req.GrantID), what).
			WithResourceName(req.Client.Name).
			WithMetadata("client_id", req.Client.ClientID).
			WithMetadata("flow", string(req.Flow)))
}

// issueGrant redeems an approved authorization request (code or device flow)
// into a grant and its first tokens, in one transaction, after checking
// again everything that may have changed since the person approved:
// membership, the organization policy, the scopes it allows, DPoP and the
// full-data role.
func (s *Service) issueGrant(ctx context.Context, req *mcpoauth.AuthRequest, jkt string, actor Actor, now time.Time) (*TokenResponse, *OAuthError) {
	invalid := oauthErr("invalid_grant", "the authorization is invalid, expired or was already used")
	if ok, err := s.members.IsActiveMember(ctx, *req.TenantID, *req.UserID); err != nil || !ok {
		return nil, s.spend(ctx, req, invalid)
	}
	pol, err := s.policy(ctx, *req.TenantID)
	if err != nil || s.blockedReason(pol, req.Client, *req.TenantID) != "" || deviceRefused(pol, req.Flow) {
		return nil, s.spend(ctx, req, invalid)
	}
	if ok, err := s.factorAllows(ctx, *req.UserID, *req.TenantID, req.SecondFactor); err != nil {
		return nil, oauthErr("server_error", "try again")
	} else if !ok {
		return nil, s.spend(ctx, req, invalid)
	}
	scopes := allowedScopes(pol, req.GrantedScopes)
	if len(scopes) == 0 {
		return nil, s.spend(ctx, req, invalid)
	}
	if pol.RequireDPoP && jkt == "" {
		return nil, s.spend(ctx, req, oauthErr("invalid_dpop_proof", "this organization requires DPoP-bound tokens"))
	}
	// A connection follows its person: nothing of their role is fixed here,
	// the reach is read at every request. A request approved by an older
	// server with the full-data box ticked follows them too.
	follows := req.FollowsPerson || req.FullData && req.Flow != mcpoauth.FlowDevice
	grant := &mcpoauth.Grant{
		ID:            shared.NewID(),
		Flow:          req.Flow,
		TenantID:      *req.TenantID,
		UserID:        *req.UserID,
		Client:        req.Client,
		Resource:      req.Resource,
		Scopes:        scopes,
		CreatedAt:     now,
		ExpiresAt:     now.Add(min(mcpoauth.GrantMaxTTL, grantLifetime(pol))),
		DPoPJKT:       jkt,
		FollowsPerson: follows,
		ReachWideSeen: follows && s.holdsFullDataNow(ctx, *req.TenantID, *req.UserID),
		WideRead:      req.WideRead,
	}
	if s.detailsAccess(pol, req.Client, *req.TenantID, req.Flow, req.FindingDetails) == DetailsAllowed {
		grant.FindingDetails = req.FindingDetails
	}
	resp, tokens, err := s.newTokens(grant, now)
	if err != nil {
		return nil, oauthErr("server_error", "try again")
	}
	replaced, err := s.repo.RedeemRequest(ctx, req.ID, grant, tokens...)
	if err != nil {
		if errors.Is(err, mcpoauth.ErrCodeReused) {
			// Lost a race with another presentation of the same code.
			if first, gerr := s.repo.GetRequest(ctx, req.ID); gerr == nil && first.Status == mcpoauth.RequestRedeemed {
				s.revokeForCodeReuse(ctx, first, actor, now)
				return nil, invalid
			}
			// Withdrawn meanwhile, or approved before the person's
			// credentials changed.
			return nil, s.spend(ctx, req, invalid)
		}
		s.log.Error("mcp oauth: create grant", "error", err.Error())
		return nil, oauthErr("server_error", "try again")
	}
	resp.Scope = mcpoauth.Join(allowedScopes(pol, grant.Scopes))
	s.logAudit(ctx, grant.TenantID.String(), grant.UserID.String(), actor,
		auditapp.NewSuccessEvent(auditdom.ActionMCPTokenIssued, auditdom.ResourceTypeMCPGrant, grant.ID.String()).
			WithResourceName(grant.Client.Name).
			WithMessage("MCP access granted to "+grant.Client.Name).
			WithMetadata("client_id", grant.Client.ClientID).
			WithMetadata("scopes", mcpoauth.Join(grant.Scopes)).
			WithMetadata("full_data", grant.ReachWideSeen).
			WithMetadata("flow", string(grant.Flow)).
			WithMetadata("address", s.addressKind(grant.Resource)))
	for _, old := range replaced {
		s.logAudit(ctx, grant.TenantID.String(), grant.UserID.String(), actor,
			auditapp.NewSuccessEvent(auditdom.ActionMCPGrantRevoked, auditdom.ResourceTypeMCPGrant, old.String()).
				WithResourceName(grant.Client.Name).
				WithMessage("MCP connection ended: "+grant.Client.Name+" connected again").
				WithMetadata("client_id", grant.Client.ClientID).
				WithMetadata("reason", mcpoauth.RevokedReplaced))
	}
	return resp, nil
}

// factorAllows applies the organization's two-factor rule to a connection.
func (s *Service) factorAllows(ctx context.Context, userID, tenantID shared.ID, proof string) (bool, error) {
	if s.factor == nil {
		return true, nil
	}
	ok, err := s.factor.ConnectionAllowed(ctx, userID, tenantID, proof)
	if err != nil {
		s.log.Error("mcp oauth: two-factor rule", "error", err.Error())
	}
	return ok, err
}

func (s *Service) refresh(ctx context.Context, form url.Values, dpopProof string, actor Actor) (*TokenResponse, *OAuthError) {
	invalid := oauthErr("invalid_grant", "the refresh token is invalid or expired")
	raw, clientID := form.Get("refresh_token"), form.Get("client_id")
	if !strings.HasPrefix(raw, mcpoauth.RefreshTokenPrefix) || clientID == "" {
		return nil, oauthErr("invalid_request", "refresh_token and client_id are required")
	}
	var address string
	if r := form.Get("resource"); r != "" {
		var ok bool
		if address, ok = s.canonicalResource(r); !ok {
			return nil, s.wrongResource()
		}
	}
	jkt, perr := s.tokenProof(ctx, dpopProof)
	if perr != nil {
		return nil, perr
	}
	now := s.now()
	grant, hash, err := s.grantByToken(ctx, raw, mcpoauth.TokenRefresh, now)
	if errors.Is(err, mcpoauth.ErrRefreshReused) {
		s.revokeForReuse(ctx, grant, actor, now)
		return nil, invalid
	}
	if err == nil && grant.Superseded && grant.RevokedAt == nil {
		s.revokeGrant(ctx, grant.TenantID, grant.ID, grant.UserID, grant.Client, mcpoauth.RevokedCredentials, actor, now)
		return nil, invalid
	}
	if err != nil || grant.Client.ClientID != clientID || !grant.Active(now) || !s.grantAddressValid(grant) {
		return nil, invalid
	}
	// A connection stays on its address.
	if address != "" && address != grant.Resource {
		return nil, otherResource()
	}
	if ok, err := s.members.IsActiveMember(ctx, grant.TenantID, grant.UserID); err != nil || !ok {
		if err == nil {
			s.revokeGrant(ctx, grant.TenantID, grant.ID, grant.UserID, grant.Client, mcpoauth.RevokedMembershipGone, actor, now)
		}
		return nil, invalid
	}
	pol, err := s.policy(ctx, grant.TenantID)
	if err != nil {
		return nil, oauthErr("server_error", "try again")
	}
	s.auditReachLoss(ctx, grant, actor)
	// A bound grant refreshes only with a proof of its key (RFC 9449 §5);
	// a bearer grant is refused once the organization requires DPoP.
	if grant.DPoPJKT != "" && jkt != grant.DPoPJKT {
		s.proofRefused(ctx, grant.ID.String(), grant.TenantID, grant.UserID, grant.ID, grant.Client, "dpop", actor, now)
		return nil, oauthErr("invalid_dpop_proof", "a proof signed by the key this grant is bound to is required")
	}
	if s.blockedReason(pol, grant.Client, grant.TenantID) != "" || !now.Before(grant.CreatedAt.Add(grantLifetime(pol))) ||
		(pol.RequireDPoP && grant.DPoPJKT == "") || deviceRefused(pol, grant.Flow) {
		s.revokeGrant(ctx, grant.TenantID, grant.ID, grant.UserID, grant.Client, mcpoauth.RevokedByPolicy, actor, now)
		return nil, invalid
	}
	if ok, err := s.factorAllows(ctx, grant.UserID, grant.TenantID, grant.SecondFactor); err != nil {
		return nil, oauthErr("server_error", "try again")
	} else if !ok {
		s.revokeGrant(ctx, grant.TenantID, grant.ID, grant.UserID, grant.Client, mcpoauth.RevokedNoSecondFactor, actor, now)
		return nil, invalid
	}
	var narrowed []mcpoauth.Scope
	if raw := form.Get("scope"); raw != "" {
		want, perr := mcpoauth.ParseScopes(raw)
		if perr != nil || len(want) == 0 || !subset(want, grant.Scopes) {
			return nil, oauthErr("invalid_scope", "a refresh can only narrow the granted scopes")
		}
		narrowed, grant.Scopes = want, want
	}
	resp, tokens, err := s.newTokens(grant, now)
	if err != nil {
		return nil, oauthErr("server_error", "try again")
	}
	stored, err := s.repo.RotateRefresh(ctx, grant.TenantID, hash, narrowed, now, tokens...)
	if err != nil {
		if errors.Is(err, mcpoauth.ErrRefreshReused) {
			// Lost a race with another use of the same token: someone else
			// holds a copy.
			s.revokeForReuse(ctx, grant, actor, now)
			return nil, invalid
		}
		s.log.Error("mcp oauth: rotate refresh token", "error", err.Error())
		return nil, oauthErr("server_error", "try again")
	}
	if stored != nil {
		resp.Scope = mcpoauth.Join(allowedScopes(pol, stored))
	}
	return resp, nil
}

func (s *Service) revokeForReuse(ctx context.Context, grant *mcpoauth.Grant, actor Actor, now time.Time) {
	if grant == nil {
		return
	}
	s.revokeGrant(ctx, grant.TenantID, grant.ID, grant.UserID, grant.Client, mcpoauth.RevokedRefreshReuse, actor, now)
	s.logAudit(ctx, grant.TenantID.String(), grant.UserID.String(), actor,
		auditapp.NewDeniedEvent(auditdom.ActionMCPRefreshReused, auditdom.ResourceTypeMCPGrant, grant.ID.String(), "refresh token reused").
			WithResourceName(grant.Client.Name).
			WithMessage("A used MCP refresh token was presented again; the connection to "+grant.Client.Name+" was revoked").
			WithMetadata("client_id", grant.Client.ClientID))
	// Once: the reused token is gone with the connection.
	s.notifyPerson(ctx, grant.TenantID, grant.UserID, shared.ID{}, notificationdom.TypeSystemAlert, "high",
		notificationdom.Msg("mcp.connection_reused", "app", grant.Client.Name), "AI connection ended",
		"A token of "+grant.Client.Name+" was used twice, so its connection was ended. Connect it again if you still use it. If you did not expect this, change your password.",
		"/settings/me/connected-apps")
}

// newTokens mints an access and a refresh token for the grant.
func (s *Service) newTokens(g *mcpoauth.Grant, now time.Time) (*TokenResponse, []mcpoauth.Token, error) {
	access, err := randomToken(mcpoauth.AccessTokenPrefix)
	if err != nil {
		return nil, nil, err
	}
	refresh, err := randomToken(mcpoauth.RefreshTokenPrefix)
	if err != nil {
		return nil, nil, err
	}
	refreshExp := now.Add(g.RefreshIdleTTL())
	if refreshExp.After(g.ExpiresAt) {
		refreshExp = g.ExpiresAt
	}
	tokens := []mcpoauth.Token{
		{Hash: s.hash(access), GrantID: g.ID, Kind: mcpoauth.TokenAccess, ExpiresAt: now.Add(g.AccessTTL())},
		{Hash: s.hash(refresh), GrantID: g.ID, Kind: mcpoauth.TokenRefresh, ExpiresAt: refreshExp},
	}
	tokenType := "Bearer"
	if g.DPoPJKT != "" {
		tokenType = "DPoP"
	}
	return &TokenResponse{
		AccessToken:  access,
		TokenType:    tokenType,
		ExpiresIn:    int(g.AccessTTL().Seconds()),
		RefreshToken: refresh,
		Scope:        mcpoauth.Join(g.Scopes),
	}, tokens, nil
}

// --- Revocation endpoint ---------------------------------------------------

// Revoke handles POST /oauth/revoke (RFC 7009): a token of the presenting
// client revokes its whole grant. Unknown tokens and other clients' tokens
// are ignored; the endpoint answers 200 either way (RFC 7009 §2.2).
func (s *Service) Revoke(ctx context.Context, raw, clientID string, actor Actor) {
	if raw == "" || clientID == "" {
		return
	}
	now := s.now()
	kind := mcpoauth.TokenAccess
	if strings.HasPrefix(raw, mcpoauth.RefreshTokenPrefix) {
		kind = mcpoauth.TokenRefresh
	}
	grant, _, err := s.grantByToken(ctx, raw, kind, now)
	if grant == nil || (err != nil && !errors.Is(err, mcpoauth.ErrRefreshReused)) || grant.Client.ClientID != clientID {
		return
	}
	if grant.RevokedAt != nil {
		return
	}
	if err := s.repo.RevokeGrant(ctx, grant.TenantID, grant.ID, mcpoauth.RevokedByClient, now); err != nil {
		s.log.Error("mcp oauth: revoke grant", "error", err.Error())
		return
	}
	s.logAudit(ctx, grant.TenantID.String(), grant.UserID.String(), actor,
		auditapp.NewSuccessEvent(auditdom.ActionMCPGrantRevoked, auditdom.ResourceTypeMCPGrant, grant.ID.String()).
			WithResourceName(grant.Client.Name).
			WithMessage("MCP connection revoked by "+grant.Client.Name).
			WithMetadata("client_id", grant.Client.ClientID).
			WithMetadata("reason", mcpoauth.RevokedByClient))
}

// --- Resource server -------------------------------------------------------

// Principal is the caller of an MCP request authenticated by an access token.
type Principal struct {
	GrantID    string
	TenantID   string
	UserID     string
	ClientID   string
	ClientName string
	// ClientRef is the application in the registry of this platform.
	ClientRef shared.ID
	Scopes    []mcpoauth.Scope
	// Permissions is what the request may do: the permissions of the
	// granted scopes the user still holds.
	Permissions []string
	// HeldAll and Held are what the user holds, scopes aside; the MCP
	// endpoint uses them to tell "ask for another scope" from "not allowed".
	HeldAll bool
	Held    []string
	// FollowsPerson: the connection reads what its person may read.
	FollowsPerson bool
	// Admin and Owner: the person's team role, read for this request, only
	// when FullData; an owner also reads the assets of private programs.
	Admin, Owner bool
	// FullData: the connection follows its person AND its
	// user holds a full-data role right now. False otherwise: the request
	// reads only what the user's scope rows allow.
	FullData bool
	// Details says whether the request may read the details of findings:
	// DetailsAllowed, or why not.
	Details DetailsAccess
	// RunsAtOnce: the person did not switch asking on for this application.
	// The organization's own choice is separate (aiact).
	RunsAtOnce bool
	// Flow is how the person signed in when they allowed the connection.
	Flow mcpoauth.Flow
}

// ErrInvalidToken is every access-token failure (unknown, expired, revoked,
// another resource, membership gone). One error, logged with its reason.
var ErrInvalidToken = errors.New("invalid access token")

// ErrRightsUnread means that what a connection may do could not be read now.
// It says nothing about the connection.
var ErrRightsUnread = errors.New("the rights are temporarily unavailable")

// rightsUnread logs why and returns ErrRightsUnread.
func (s *Service) rightsUnread(what string, grantID shared.ID, err error) error {
	s.log.Warn("mcp oauth: rights not read", "what", what, "grant_id", grantID.String(), "error", logger.SanitizeError(err))
	return ErrRightsUnread
}

// boundTokenProof checks the proof of the key a token is bound to.
func (s *Service) boundTokenProof(ctx context.Context, grant *mcpoauth.Grant, raw string, dp DPoPRequest, now time.Time) error {
	if !strings.EqualFold(dp.Scheme, "DPoP") {
		return ErrDPoP
	}
	p, err := s.verifyDPoP(ctx, dp.Proof, dpop.Expect{Method: dp.Method, URL: grant.Resource, AccessToken: raw, Now: now})
	if errors.Is(err, errReplayStore) {
		return errReplayStore
	}
	if err != nil || p.JKT != grant.DPoPJKT {
		return ErrDPoP
	}
	return nil
}

// AuthenticateAccessToken checks an MCP request's bearer token and returns
// its principal, with the permissions recomputed from the user's current
// access. called is the organization of the own address the request came to,
// nil at the shared address; a proof of a bound token names that address.
func (s *Service) AuthenticateAccessToken(ctx context.Context, raw, ip string, called *shared.ID, dp DPoPRequest) (*Principal, error) {
	if !strings.HasPrefix(raw, mcpoauth.AccessTokenPrefix) {
		return nil, ErrInvalidToken
	}
	now := s.now()
	grant, _, err := s.grantByToken(ctx, raw, mcpoauth.TokenAccess, now)
	if err != nil {
		return nil, ErrInvalidToken
	}
	if !grant.Active(now) || !s.grantAddressValid(grant) {
		return nil, ErrInvalidToken
	}
	// SECURITY: the address called, the token's and its organization agree.
	if grant.Resource != s.addressOf(called) {
		s.proofRefused(ctx, "address:"+grant.ID.String(), grant.TenantID, grant.UserID, grant.ID, grant.Client, "address", Actor{IP: ip}, now)
		return nil, ErrInvalidToken
	}
	// A bound token needs the DPoP scheme and a fresh proof of its key
	// covering this token; a bearer token must not claim the DPoP scheme.
	if grant.DPoPJKT != "" {
		if err := s.boundTokenProof(ctx, grant, raw, dp, now); err != nil {
			// Refused either way, but the server's own failure is not a
			// missing proof.
			if !errors.Is(err, errReplayStore) {
				s.proofRefused(ctx, grant.ID.String(), grant.TenantID, grant.UserID, grant.ID, grant.Client, "dpop", Actor{IP: ip}, now)
			}
			return nil, err
		}
	} else if strings.EqualFold(dp.Scheme, "DPoP") {
		return nil, ErrDPoP
	}
	p, err := s.principalOf(ctx, grant, now, s.permissions)
	if errors.Is(err, ErrRightsUnread) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, err
	}
	if err := s.repo.TouchGrant(ctx, grant.TenantID, grant.ID, ip, now); err != nil {
		s.log.Debug("mcp oauth: touch grant", "error", err.Error())
	}
	return p, nil
}

// PrincipalOfConnection is the principal of a connection of the person, as
// its application would have it now: for a change they confirmed in the
// console. The permissions come from the database, never from a cache.
// ErrInvalidToken: the connection has ended or is not allowed any more;
// ErrRightsUnread: that could not be read.
func (s *Service) PrincipalOfConnection(ctx context.Context, tenantID, userID, grantID shared.ID) (*Principal, error) {
	if s.connections == nil {
		return nil, ErrInvalidToken
	}
	if s.permissionsDB == nil {
		return nil, ErrRightsUnread
	}
	grant, err := s.connections.GetGrant(ctx, tenantID, grantID)
	if errors.Is(err, mcpoauth.ErrNotFound) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, s.rightsUnread("connection", grantID, err)
	}
	now := s.now()
	if grant.UserID != userID || !grant.Active(now) || !s.grantAddressValid(grant) {
		return nil, ErrInvalidToken
	}
	return s.principalOf(ctx, grant, now, s.permissionsDB)
}

// principalOf is what a live connection may do now: the person's current
// access as permissions has it, narrowed by the scopes and by the
// organization's policy. ErrRightsUnread: one of them could not be read.
func (s *Service) principalOf(ctx context.Context, grant *mcpoauth.Grant, now time.Time, permissions HolderPermissions) (*Principal, error) {
	ok, err := s.members.IsActiveMember(ctx, grant.TenantID, grant.UserID)
	if err != nil && !shared.IsNotFound(err) {
		return nil, s.rightsUnread("membership", grant.ID, err)
	}
	if err != nil || !ok {
		s.log.Debug("mcp oauth: token of an inactive membership", "grant_id", grant.ID.String())
		return nil, ErrInvalidToken
	}
	all, held, err := permissions.HeldPermissions(ctx, grant.TenantID, grant.UserID)
	if err != nil {
		return nil, s.rightsUnread("permissions", grant.ID, err)
	}
	pol, err := s.policy(ctx, grant.TenantID)
	if err != nil {
		return nil, s.rightsUnread("policy", grant.ID, err)
	}
	if s.blockedReason(pol, grant.Client, grant.TenantID) != "" || (pol.RequireDPoP && grant.DPoPJKT == "") ||
		deviceRefused(pol, grant.Flow) || !now.Before(grant.CreatedAt.Add(grantLifetime(pol))) {
		return nil, ErrInvalidToken
	}
	allowed := allowedScopes(pol, grant.Scopes)
	scopePerms := mcpoauth.Permissions(allowed)
	effective := scopePerms
	if !all {
		effective = intersect(scopePerms, held)
	}
	// The person's reach is read now: a role they lost is lost here on this
	// request, and a role they gained counts from this request.
	fullData := grant.ReadsAsPerson() && s.holdsFullData(ctx, grant.TenantID, grant.UserID, all)
	var admin, owner bool
	if fullData {
		admin, owner = s.teamRole(ctx, grant.TenantID, grant.UserID)
	}
	return &Principal{
		GrantID:       grant.ID.String(),
		TenantID:      grant.TenantID.String(),
		UserID:        grant.UserID.String(),
		ClientID:      grant.Client.ClientID,
		ClientName:    grant.Client.Name,
		ClientRef:     grant.Client.ID,
		Scopes:        grant.Scopes,
		Permissions:   effective,
		HeldAll:       all,
		Held:          held,
		FullData:      fullData,
		FollowsPerson: grant.ReadsAsPerson(),
		Admin:         admin,
		Owner:         owner,
		Details:       s.detailsAccess(pol, grant.Client, grant.TenantID, grant.Flow, grant.FindingDetails),
		RunsAtOnce:    !grant.AsksFirst(),
		Flow:          grant.Flow,
	}, nil
}

// --- helpers ---------------------------------------------------------------

// grantByToken looks a token up under the current pepper, then the previous
// ones (a key rotation must not sign every connected application out).
func (s *Service) grantByToken(ctx context.Context, raw string, kind mcpoauth.TokenKind, now time.Time) (*mcpoauth.Grant, string, error) {
	var lastErr error = mcpoauth.ErrNotFound
	for _, p := range append([]string{s.pepper}, s.oldPeppers...) {
		h := crypto.HashTokenPeppered(raw, p)
		g, err := s.repo.GetGrantByToken(ctx, h, kind, now)
		if err == nil || errors.Is(err, mcpoauth.ErrRefreshReused) {
			return g, h, err
		}
		lastErr = err
	}
	return nil, "", lastErr
}

func (s *Service) hash(raw string) string { return crypto.HashTokenPeppered(raw, s.pepper) }

// randomToken returns prefix + 256 random bits, base64url.
func randomToken(prefix string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random token: %w", err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// verifyPKCE checks an S256 code verifier against the stored challenge in
// constant time.
func verifyPKCE(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

// withQuery adds parameters to a redirect URI, keeping its own query. Empty
// values are left out.
func withQuery(base string, params map[string]string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	q := u.Query()
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func intersect(a, b []string) []string {
	set := make(map[string]bool, len(b))
	for _, x := range b {
		set[x] = true
	}
	out := []string{}
	for _, x := range a {
		if set[x] {
			out = append(out, x)
		}
	}
	return out
}

func subset(a, b []mcpoauth.Scope) bool {
	set := make(map[mcpoauth.Scope]bool, len(b))
	for _, x := range b {
		set[x] = true
	}
	for _, x := range a {
		if !set[x] {
			return false
		}
	}
	return true
}

func idString(id *shared.ID) string {
	if id == nil {
		return ""
	}
	return id.String()
}

func (s *Service) logAudit(ctx context.Context, tenantID, userID string, actor Actor, event auditapp.AuditEvent) {
	if s.audit == nil {
		return
	}
	if err := s.audit.LogEvent(ctx, auditapp.AuditContext{
		TenantID: tenantID, ActorID: userID, ActorIP: actor.IP, UserAgent: actor.UserAgent, RequestID: actor.RequestID,
	}, event); err != nil {
		s.log.Warn("mcp oauth: audit", "error", err.Error())
	}
}

// revokeGrant ends a connection on a refused or reused credential and records
// why. The request is refused either way; a failed revocation is an error in
// the log and a failure in the audit log, because the connection stays usable
// until it expires. Reuse of a code or token has its own entry.
func (s *Service) revokeGrant(ctx context.Context, tenantID, grantID, userID shared.ID, client mcpoauth.Client, reason string, actor Actor, now time.Time) {
	event := auditapp.NewSuccessEvent(auditdom.ActionMCPGrantRevoked, auditdom.ResourceTypeMCPGrant, grantID.String()).
		WithMessage("MCP connection ended: " + client.Name)
	if err := s.repo.RevokeGrant(ctx, tenantID, grantID, reason, now); err != nil {
		s.log.Error("revoke grant failed", "grant_id", grantID.String(), "reason", reason, "error", logger.SanitizeError(err))
		event = auditapp.NewFailureEvent(auditdom.ActionMCPGrantRevoked, auditdom.ResourceTypeMCPGrant, grantID.String(), nil).
			WithSeverity(auditdom.SeverityHigh).
			WithMessage("MCP connection could not be ended: " + client.Name)
	} else if reason == mcpoauth.RevokedRefreshReuse || reason == mcpoauth.RevokedCodeReuse {
		return
	}
	s.logAudit(ctx, tenantID.String(), userID.String(), actor,
		event.WithResourceName(client.Name).WithMetadata("client_id", client.ClientID).WithMetadata("reason", reason))
}

// proofRefused records a real code or token presented without the proof it
// needs. key is what was presented: one entry an hour for each, so repeating
// the request does not fill the log. A code or token that does not exist is
// never recorded.
func (s *Service) proofRefused(ctx context.Context, key string, tenantID, userID, resource shared.ID, client mcpoauth.Client, kind string, actor Actor, now time.Time) {
	if !s.refusals.first(key, now) {
		return
	}
	what, message := kind+" proof refused", "An MCP request for "+client.Name+" came without the proof it needs"
	if kind == "address" {
		what, message = "token used at another address", "A token of "+client.Name+" was presented at an address it was not issued for"
	}
	s.logAudit(ctx, tenantID.String(), userID.String(), actor,
		auditapp.NewDeniedEvent(auditdom.ActionMCPProofRefused, auditdom.ResourceTypeMCPGrant, resource.String(), what).
			WithResourceName(client.Name).
			WithMessage(message).
			WithMetadata("client_id", client.ClientID).
			WithMetadata("reason", kind))
}

// recentRefusals remembers what was recorded in the last hour, in this
// process.
type recentRefusals struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

const (
	refusalWindow = time.Hour
	maxRefusals   = 1000
)

// first reports whether key was not seen in the last hour. When the table is
// full of recent keys nothing more is recorded until one is old.
func (r *recentRefusals) first(key string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if at, ok := r.seen[key]; ok && now.Sub(at) < refusalWindow {
		return false
	}
	if len(r.seen) >= maxRefusals {
		for k, at := range r.seen {
			if now.Sub(at) >= refusalWindow {
				delete(r.seen, k)
			}
		}
		if len(r.seen) >= maxRefusals {
			return false
		}
	}
	if r.seen == nil {
		r.seen = map[string]time.Time{}
	}
	r.seen[key] = now
	return true
}
