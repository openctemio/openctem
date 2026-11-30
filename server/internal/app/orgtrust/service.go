// Package orgtrust manages trusts between organizations (RFC-058): a host
// organization trusts a home organization, the home organization accepts,
// and external members from that home may then satisfy the host's SSO and 2FA
// policy with a session from their home identity provider.
//
// Threat model. A trust lets another organization's identity provider vouch
// for people inside the host, so:
//
//   - it is two-sided: only the host's owner may ask, only the home's owner
//     may accept (both with step-up at the route), and either side may end it;
//   - the home is named by a domain it holds verified for SSO, so a host can
//     never trust an organization that does not own the addresses it signs in;
//   - a trust grants nothing until accepted, and grants no access by itself:
//     the person still needs an invitation to the host;
//   - ending a trust suspends, in the host only, every external member homed
//     in that organization;
//   - every change is audited, at critical severity, in both organizations.
//
// Asking must not tell the host anything about other organizations: any owner
// can ask, so an answer that differed by domain would list which domains are
// held on this instance and by whom. Hence:
//
//   - every request gets the same answer: a pending request for the domain the
//     host typed. A domain nobody holds is stored as a request with no home,
//     which no other organization sees and which never becomes active;
//   - the host sees the domain, never the home's name or id, until the home
//     accepts (list, settings change, audit rows in the host's log);
//   - a home declining a request detaches it: the host keeps seeing it
//     pending, exactly like a domain nobody holds;
//   - the home-side work (its audit row, its administrators' notice) runs
//     after the answer, so the answer takes the same path either way;
//   - a host makes at most MaxRequestsPerDay requests a day (withdrawn ones
//     count), and a home is told about one host's requests at most once per
//     NoticeQuietPeriod, so withdrawing and asking again cannot flood it.
package orgtrust

import (
	"context"
	"errors"
	"fmt"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/orgtrust"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/verifieddomain"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// MaxTrustsPerOrganization caps the trusts one organization holds (as host
// or home).
const MaxTrustsPerOrganization = 200

// MaxRequestsPerDay caps the trust requests one host makes in 24 hours.
const MaxRequestsPerDay = 10

// NoticeQuietPeriod: a home is told about one host's requests at most once
// per period.
const NoticeQuietPeriod = 7 * 24 * time.Hour

// ErrNotYourSide refuses an action the caller's organization may not take on
// this trust (the host updates; the home accepts).
var ErrNotYourSide = fmt.Errorf("%w: your organization cannot do this on this trust", shared.ErrForbidden)

// ErrTooManyTrusts refuses a trust over MaxTrustsPerOrganization.
var ErrTooManyTrusts = orgtrust.ErrTooMany

// ErrDailyLimit refuses a request over MaxRequestsPerDay.
var ErrDailyLimit = orgtrust.ErrDailyLimit

// ErrInvalidDomain refuses a home domain that is not a valid domain name.
var ErrInvalidDomain = fmt.Errorf("%w: home_domain must be a domain name such as partner.com", shared.ErrValidation)

// DomainOwnerLookup answers which organization holds an email domain verified
// for SSO.
type DomainOwnerLookup interface {
	OwnerOfDomain(ctx context.Context, domain string) (shared.ID, bool, error)
}

// Members is what the trust service needs from the member side.
type Members interface {
	SuspendExternalMembersFromHome(ctx context.Context, host, home shared.ID, reason string) (int, error)
	NotifyAdminsMsg(ctx context.Context, tenantID shared.ID, msg *notificationdom.Message, title, body, severity string)
	TenantName(ctx context.Context, tenantID shared.ID) string
}

// Service manages trusts.
type Service struct {
	repo    orgtrust.Repository
	owners  DomainOwnerLookup
	members Members
	audit   *auditapp.AuditService
	logger  *logger.Logger
	limits  orgtrust.RequestLimits
	// later runs work for the other organization after the caller's answer.
	later func(func())
}

// NewService builds the trust service.
func NewService(repo orgtrust.Repository, owners DomainOwnerLookup, members Members, auditSvc *auditapp.AuditService, log *logger.Logger) *Service {
	s := &Service{
		repo: repo, owners: owners, members: members, audit: auditSvc, logger: log.With("service", "org_trust"),
		limits: orgtrust.RequestLimits{PerDay: MaxRequestsPerDay, MaxTrusts: MaxTrustsPerOrganization, QuietPeriod: NoticeQuietPeriod},
	}
	s.later = s.inBackground
	return s
}

// SetSideEffectRunner replaces how the other organization's audit row and
// notice run (tests run them inline; the default is a goroutine).
func (s *Service) SetSideEffectRunner(run func(func())) { s.later = run }

func (s *Service) inBackground(f func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.logger.Error("trust side effect panicked", "panic", fmt.Sprint(r))
			}
		}()
		f()
	}()
}

// View is a trust seen from one of its organizations.
type View struct {
	Trust *orgtrust.Trust
	// Direction: "outgoing" (this organization is the host) or "incoming"
	// (this organization is the home).
	Direction string
	// OtherName is the other organization's name. For the host it is empty
	// until the home accepts.
	OtherName string
	// Domain is the domain the host asked for (host side only).
	Domain string
}

// hostView is a trust as its host sees it: the domain it asked for, and the
// home's name only once the home accepted.
func (s *Service) hostView(ctx context.Context, t *orgtrust.Trust) View {
	v := View{Trust: t, Direction: "outgoing", Domain: t.HomeDomain}
	if t.IsActive() && t.HasHome() {
		v.OtherName = s.members.TenantName(ctx, t.HomeTenantID)
	}
	return v
}

func (s *Service) viewFor(ctx context.Context, tenantID shared.ID, t *orgtrust.Trust) View {
	if t.HasHome() && t.HomeTenantID == tenantID {
		return View{Trust: t, Direction: "incoming", OtherName: s.members.TenantName(ctx, t.HostTenantID)}
	}
	return s.hostView(ctx, t)
}

// List returns the trusts tenantID is host or home of.
func (s *Service) List(ctx context.Context, tenantID shared.ID) ([]View, error) {
	trusts, err := s.repo.ListForTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]View, 0, len(trusts))
	for _, t := range trusts {
		out = append(out, s.viewFor(ctx, tenantID, t))
	}
	return out, nil
}

// Request asks to trust the organization that holds homeDomain. The caller
// is an owner of host (route) who re-authenticated (route). The answer is the
// same whether or not an organization holds the domain.
func (s *Service) Request(ctx context.Context, host shared.ID, actor shared.ID, homeDomain string, settings orgtrust.Settings, actx auditapp.AuditContext) (*View, error) {
	domain, err := verifieddomain.NormalizeDomain(homeDomain)
	if err != nil {
		return nil, ErrInvalidDomain
	}
	home, ok, err := s.owners.OwnerOfDomain(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("look up the domain holder: %w", err)
	}
	if !ok {
		home = shared.ID{}
	}
	// The host's own domain is refused (ErrSelf): the host already knows
	// which domains it manages.
	t, err := orgtrust.New(host, home, domain, settings, actor)
	if err != nil {
		return nil, err
	}
	outcome, err := s.repo.CreateRequest(ctx, t, s.limits)
	if err != nil {
		return nil, err
	}
	s.recordSide(ctx, actx, host, t, audit.ActionSSOTrustRequested, "Trust requested for "+domain)
	if t.HasHome() {
		homeID := t.HomeTenantID
		s.runLater(ctx, func(bg context.Context) {
			hostName := s.members.TenantName(bg, host)
			s.recordSide(bg, actx, homeID, t, audit.ActionSSOTrustRequested, fmt.Sprintf("Trust requested by %s", hostName))
			if outcome.NotifyHome {
				s.members.NotifyAdminsMsg(bg, homeID, notificationdom.Msg("trust.requested", "org", hostName), "An organization asks to trust yours",
					fmt.Sprintf("%s asks to let your people sign in to it with your single sign-on. An owner can accept or decline it in Settings > Security > Trusted organizations.", hostName),
					notificationdom.SeverityMedium)
			}
		})
	}
	v := s.hostView(ctx, t)
	return &v, nil
}

// Accept accepts a trust the caller's organization (home) was asked for.
// attestsMFA is the home owner's statement that its identity provider
// enforces MFA for everyone.
func (s *Service) Accept(ctx context.Context, home, id, actor shared.ID, attestsMFA bool, actx auditapp.AuditContext) (*View, error) {
	t, err := s.repo.GetForTenant(ctx, home, id)
	if err != nil {
		return nil, err
	}
	if !t.HasHome() || t.HomeTenantID != home {
		return nil, ErrNotYourSide
	}
	if err := t.Accept(actor, attestsMFA, time.Now().UTC()); err != nil {
		return nil, err
	}
	if err := s.repo.Accept(ctx, t); err != nil {
		return nil, err
	}
	hostName, homeName := s.members.TenantName(ctx, t.HostTenantID), s.members.TenantName(ctx, home)
	msg := fmt.Sprintf("Trust accepted: %s trusts %s", hostName, homeName)
	s.recordSide(ctx, actx, home, t, audit.ActionSSOTrustAccepted, msg)
	s.recordSide(ctx, actx, t.HostTenantID, t, audit.ActionSSOTrustAccepted, msg)
	s.members.NotifyAdminsMsg(ctx, t.HostTenantID, notificationdom.Msg("trust.accepted", "org", homeName), "A trusted organization accepted",
		fmt.Sprintf("%s accepted your trust: its people can now sign in to your organization with their own single sign-on.", homeName),
		notificationdom.SeverityMedium)
	return &View{Trust: t, Direction: "incoming", OtherName: hostName}, nil
}

// Update changes the host's settings of a trust.
func (s *Service) Update(ctx context.Context, host, id shared.ID, settings orgtrust.Settings, actx auditapp.AuditContext) (*View, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	t, err := s.repo.GetForTenant(ctx, host, id)
	if err != nil {
		return nil, err
	}
	if t.HostTenantID != host {
		return nil, ErrNotYourSide
	}
	readAt := t.UpdatedAt
	t.Settings = settings
	t.UpdatedAt = time.Now().UTC()
	if err := s.repo.UpdateSettings(ctx, t, readAt); err != nil {
		return nil, err
	}
	s.recordSide(ctx, actx, host, t, audit.ActionSSOTrustUpdated, "Trust settings changed")
	if t.HasHome() {
		homeID := t.HomeTenantID
		s.runLater(ctx, func(bg context.Context) {
			s.recordSide(bg, actx, homeID, t, audit.ActionSSOTrustUpdated, "Trust settings changed")
		})
	}
	v := s.hostView(ctx, t)
	return &v, nil
}

// Revoke ends a trust from either side (a host withdrawing, a home declining
// or withdrawing). Ending an active trust suspends every external member of
// the host homed in the home, in the host.
//
// A home declining a request that is still waiting detaches it: the host keeps
// its pending request, which can never become active, and is not told, so a
// decline looks the same to the host as a domain nobody holds.
func (s *Service) Revoke(ctx context.Context, tenantID, id shared.ID, actx auditapp.AuditContext) error {
	t, err := s.repo.GetForTenant(ctx, tenantID, id)
	if err != nil {
		return err
	}
	byHome := t.HasHome() && tenantID == t.HomeTenantID
	if byHome && !t.IsActive() {
		if err := s.repo.Decline(ctx, tenantID, id); err != nil {
			return err
		}
		s.recordSide(ctx, actx, tenantID, t, audit.ActionSSOTrustRevoked, "Trust request declined")
		return nil
	}
	if err := s.repo.Delete(ctx, tenantID, id); err != nil {
		return err
	}
	suspended := 0
	if t.IsActive() {
		n, serr := s.members.SuspendExternalMembersFromHome(ctx, t.HostTenantID, t.HomeTenantID, tenantdom.SuspendedReasonTrustRevoked)
		if serr != nil {
			s.logger.Error("suspend external members after a trust ended", "host_tenant_id", t.HostTenantID.String(), "error", serr)
		}
		suspended = n
	}
	if byHome {
		// The home ends an active trust: the host already knows its name.
		msg := fmt.Sprintf("Trust ended by the home organization; %d external member(s) suspended", suspended)
		s.recordSide(ctx, actx, tenantID, t, audit.ActionSSOTrustRevoked, msg)
		s.recordSide(ctx, actx, t.HostTenantID, t, audit.ActionSSOTrustRevoked, msg)
		endedBy := s.members.TenantName(ctx, tenantID)
		s.members.NotifyAdminsMsg(ctx, t.HostTenantID, notificationdom.Msg("trust.ended", "org", endedBy), "A trust between organizations ended",
			fmt.Sprintf("%s ended the trust with your organization.", endedBy),
			notificationdom.SeverityMedium)
		return nil
	}
	msg := fmt.Sprintf("Trust ended by the host; %d external member(s) suspended", suspended)
	if !t.IsActive() {
		msg = "Trust request withdrawn"
	}
	s.recordSide(ctx, actx, tenantID, t, audit.ActionSSOTrustRevoked, msg)
	if !t.HasHome() {
		return nil
	}
	homeID, active := t.HomeTenantID, t.IsActive()
	s.runLater(ctx, func(bg context.Context) {
		s.recordSide(bg, actx, homeID, t, audit.ActionSSOTrustRevoked, msg)
		// A withdrawn request tells the home nothing: asking and withdrawing
		// over and over must not flood its administrators.
		if active {
			endedBy := s.members.TenantName(bg, tenantID)
			s.members.NotifyAdminsMsg(bg, homeID, notificationdom.Msg("trust.ended", "org", endedBy), "A trust between organizations ended",
				fmt.Sprintf("%s ended the trust with your organization.", endedBy),
				notificationdom.SeverityMedium)
		}
	})
	return nil
}

// runLater runs work for the other organization after the caller's answer,
// detached from the request's cancellation.
func (s *Service) runLater(ctx context.Context, f func(context.Context)) {
	bg := context.WithoutCancel(ctx)
	s.later(func() { f(bg) })
}

// recordSide writes the audit row in one organization's log. The host's row
// names the home only once the home accepted; before that it carries the
// domain the host asked for.
func (s *Service) recordSide(ctx context.Context, actx auditapp.AuditContext, tenantID shared.ID, t *orgtrust.Trust, action audit.Action, message string) {
	if s.audit == nil {
		return
	}
	a := actx
	a.TenantID = tenantID.String()
	ev := auditapp.NewSuccessEvent(action, audit.ResourceTypeOrgTrust, t.ID.String()).
		WithSeverity(audit.SeverityCritical).
		WithMessage(message).
		WithMetadata("host_tenant_id", t.HostTenantID.String()).
		WithMetadata("max_role", string(t.Settings.MaxRole)).
		WithMetadata("require_mfa_evidence", t.Settings.RequireMFAEvidence).
		WithMetadata("home_attests_mfa", t.HomeAttestsMFA)
	isHome := t.HasHome() && tenantID == t.HomeTenantID
	if isHome || t.IsActive() {
		ev = ev.WithMetadata("home_tenant_id", t.HomeTenantID.String())
	}
	if !isHome && t.HomeDomain != "" {
		ev = ev.WithMetadata("home_domain", t.HomeDomain)
	}
	if err := s.audit.LogEvent(ctx, a, ev); err != nil {
		s.logger.Error("audit trust change", "error", err)
	}
}

// IsNotFound reports whether err means the trust is unknown to the caller.
func IsNotFound(err error) bool {
	return errors.Is(err, orgtrust.ErrNotFound)
}
