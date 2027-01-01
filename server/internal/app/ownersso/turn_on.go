package ownersso

import (
	"context"
	"errors"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/organizationsetup"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

const roleOwner = "owner"

// review is what an owner is shown from the facts of a draft. Reading it and
// turning the draft on work it out the same way.
func (s *Service) review(tenantID shared.ID, admissions Admissions) func(context.Context, *ssodraft.Facts) (ssodraft.Review, error) {
	return func(ctx context.Context, f *ssodraft.Facts) (ssodraft.Review, error) {
		d := f.Draft
		out := ssodraft.Review{
			DraftID: d.ID, Revision: d.Revision, Provider: d.Provider, ClientID: d.ClientID,
			DirectoryID: d.DirectoryID, SecretExpiresOn: d.SecretExpiresOn,
			PreparedBy: f.PreparedByName, PreparedByRole: f.PreparedByRole, PreparedAt: d.PreparedAt,
			SSORequired: f.SSORequired, Members: f.Members,
		}
		workspace := ""
		if t := d.Test; t != nil {
			workspace = t.WorkspaceDomain
			out.Test = ssodraft.ReviewTest{By: f.TestedByName, Account: safetext.Name(t.Account), WorkspaceDomain: safetext.Name(workspace), At: t.At}
		}
		if f.Replaces != nil {
			out.Replaces = f.Replaces.ClientID
			out.KeptAutoProvision, out.KeptRole, out.KeptOn = f.Replaces.AutoProvision, f.Replaces.Role, f.Replaces.On
			for _, domain := range f.Replaces.Domains {
				out.KeptDomains = append(out.KeptDomains, safetext.Name(domain))
			}
		}
		// A new connection admits the tested workspace only. A replaced one
		// keeps its domains, so its new people are not narrowed by the test.
		only := workspace
		if f.Replaces != nil {
			only = ""
		}
		var err error
		out.NewPeopleDomains, out.NewPeopleRole, err = admissions.NewPeople(ctx, tenantID, f.Replaces, only)
		return out, err
	}
}

// Review answers what an owner is shown before turning the draft on.
func (s *Service) Review(ctx context.Context, a Actor, id shared.ID) (*ssodraft.Review, error) {
	if !a.Owner {
		return nil, ErrOwnerOnly
	}
	f, err := s.d.TurnOns.Facts(ctx, a.TenantID, id)
	if err != nil {
		return nil, err
	}
	out, err := s.review(a.TenantID, s.d.Admissions)(ctx, f)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// SendBack returns the draft to whoever prepared it.
func (s *Service) SendBack(ctx context.Context, a Actor, id shared.ID, revision int, actx auditapp.AuditContext) (*Draft, error) {
	if !a.Owner {
		return nil, ErrOwnerOnly
	}
	if err := s.mayChange(ctx, a.TenantID); err != nil {
		return nil, err
	}
	if err := s.d.Drafts.SendBack(ctx, a.TenantID, id, revision, a.UserID); err != nil {
		return nil, err
	}
	d, err := s.d.Drafts.Get(context.WithoutCancel(ctx), a.TenantID, id)
	if err != nil {
		return nil, err
	}
	s.auditDraft(ctx, a, d, auditdom.ActionSSODraftSentBack, "Sign-in setup sent back", actx, nil)
	s.announceSentBack(ctx, a, id)
	return s.draft(ctx, a.TenantID, id)
}

// TurnOnInput is what the owner sends to turn a draft on.
type TurnOnInput struct {
	Revision int
	// Seen is the fingerprint of the review the owner looked at.
	Seen string
	// TOTP is the code of the authenticator app.
	TOTP string
	// SetUp: the code is the first one of the authenticator being set up,
	// which this call activates before it turns the draft on.
	SetUp bool
	// SetupToken is the setup cookie, which holds the secret that was shown.
	SetupToken string
}

// TurnOnResult is what a turn-on did.
type TurnOnResult struct {
	// Connection is nil when Refused is set.
	Connection *Connection
	// Activated: this call made the authenticator count in the organization.
	Activated bool
	// RecoveryCodes are those of an authenticator this call turned on; one the
	// account already had gets none. They have to reach the person: they are
	// not shown again.
	RecoveryCodes []string
	// Refused is why the draft was not turned on although the authenticator
	// was activated.
	Refused error
}

// TwoFactorNeeded refuses a turn-on by an owner without an authenticator that
// counts here, and says how to set one up.
type TwoFactorNeeded struct {
	Way             TurnOnWay
	AnotherOwnerCan bool
}

func (e *TwoFactorNeeded) Error() string {
	return "set up an authenticator app to turn single sign-on on"
}

// turnOnWay is how an owner whose account asks for method proves themselves to
// turn a draft on. setup is nil unless the account has no password and no
// sign-in of its own.
func turnOnWay(method authapp.StepUpMethod, setup *authapp.CompanySetup) TurnOnWay {
	switch {
	case method == authapp.StepUpTOTP:
		// A company account can still lose the phone: say how it proves who it is.
		if setup == nil || setup.Reason == authapp.SetupReasonOtherOrganization {
			return TurnOnWay{Way: WayCode}
		}
		return TurnOnWay{Way: WayCode, First: FirstMail, SignInFirst: setup.SignInFirst, Reason: setup.Reason}
	case method == authapp.StepUpPassword:
		return TurnOnWay{Way: WaySetUp, First: FirstPassword}
	case setup == nil:
		return TurnOnWay{Way: WaySetUp, First: FirstSignIn}
	case setup.Reason != "":
		return TurnOnWay{Way: WayPlatform, Reason: setup.Reason}
	}
	return TurnOnWay{Way: WaySetUp, First: FirstMail, SignInFirst: setup.SignInFirst}
}

// wayFor is turnOnWay for the person who asks.
func (s *Service) wayFor(ctx context.Context, a Actor, method authapp.StepUpMethod) (TurnOnWay, error) {
	var setup *authapp.CompanySetup
	if method != authapp.StepUpPassword {
		var err error
		setup, err = s.d.Proofs.CompanySetupFor(ctx, a.UserID.String(), a.SessionID, a.TenantID.String())
		if err != nil {
			return TurnOnWay{}, err
		}
	}
	return turnOnWay(method, setup), nil
}

// setsUpHere: an authenticator can be set up inside the turn-on call. Only an
// owner who signs in through this organization's company sign-in does, with a
// mailed code or a setup code of the platform administrator.
func (w TurnOnWay) setsUpHere() bool {
	if w.Way == WayPlatform {
		return w.Reason != authapp.SetupReasonOtherOrganization
	}
	return w.Way == WaySetUp && w.First == FirstMail
}

// TurnOn turns the draft into the organization's connection. Only an owner
// does, with the code of their authenticator app typed now: an open step-up
// window, a password and a recent sign-in at a provider do not count.
func (s *Service) TurnOn(ctx context.Context, a Actor, id shared.ID, in TurnOnInput, actx auditapp.AuditContext) (*TurnOnResult, error) {
	if !a.Owner {
		return nil, ErrOwnerOnly
	}
	if err := s.mayChange(ctx, a.TenantID); err != nil {
		return nil, err
	}
	turnOn, err := s.turnOnRequest(ctx, a, id, in)
	if err != nil {
		return nil, err
	}
	// Everything that refuses anyway refuses before a code is spent; the
	// transaction checks it all again.
	facts, err := s.d.TurnOns.Facts(ctx, a.TenantID, id)
	if err != nil {
		return nil, err
	}
	if _, err := turnOn.Check(ctx, facts); err != nil {
		return nil, err
	}
	actx.TenantID = a.TenantID.String()
	codes, activated, err := s.typedCode(ctx, a, in, actx)
	if err != nil {
		return nil, err
	}
	if activated {
		// The authenticator counts here now: what follows finishes, and the
		// person learns it, whatever becomes of the connection.
		ctx = context.WithoutCancel(ctx)
	}
	done, err := s.write(ctx, turnOn)
	if err != nil {
		if activated {
			return &TurnOnResult{Activated: true, RecoveryCodes: codes, Refused: err}, nil
		}
		return nil, err
	}
	// The connection is on: a request that ends now still records and tells.
	ctx = context.WithoutCancel(ctx)
	out := s.turnedOn(ctx, a, done)
	s.recordTurnOn(ctx, a, done, out, actx)
	if s.d.Owners != nil {
		action := authapp.ConnectionChanged
		switch {
		case done.Created:
			action = authapp.ConnectionAdded
		case done.WasOff:
			action = authapp.ConnectionTurnedOn
		}
		s.d.Owners.ConnectionChanged(ctx, authapp.ConnectionChange{
			TenantID: a.TenantID, Action: action, Provider: out.Provider, Name: out.Name,
			ActorID: a.UserID, ActorEmail: actx.ActorEmail,
		})
	}
	return &TurnOnResult{Connection: out, Activated: activated, RecoveryCodes: codes}, nil
}

func (s *Service) turnOnRequest(ctx context.Context, a Actor, id shared.ID, in TurnOnInput) (ssodraft.TurnOn, error) {
	connection, organization, err := s.d.Proofs.SignInConnection(ctx, a.UserID.String(), a.SessionID)
	if err != nil {
		return ssodraft.TurnOn{}, err
	}
	return s.asking(ssodraft.TurnOn{
		TenantID: a.TenantID, DraftID: id, ActorID: a.UserID, Revision: in.Revision, Seen: in.Seen, Now: time.Now(),
		ActorConnection: connection, ActorOrganization: organization,
	}, s.d.Admissions), nil
}

// asking gives turnOn the functions that answer from admissions.
func (s *Service) asking(turnOn ssodraft.TurnOn, admissions Admissions) ssodraft.TurnOn {
	tenantID := turnOn.TenantID
	turnOn.Review = s.review(tenantID, admissions)
	turnOn.SameWorkspace = func(ctx context.Context, r *ssodraft.Replaced, domain string) (bool, error) {
		return admissions.SameWorkspace(ctx, tenantID, r, domain)
	}
	turnOn.Room = func(ctx context.Context) error { return admissions.RoomForConnection(ctx, tenantID) }
	return turnOn
}

// typedCode checks the code of the owner's authenticator app. When the owner
// has none that counts here and asked to set it up, the code activates the one
// being set up, and its recovery codes are returned, or adds the one the
// account already has to this organization.
func (s *Service) typedCode(ctx context.Context, a Actor, in TurnOnInput, actx auditapp.AuditContext) (codes []string, activated bool, err error) {
	method, err := s.d.Proofs.StepUpMethodFor(ctx, a.UserID.String(), a.TenantID.String())
	if err != nil {
		return nil, false, err
	}
	if method == authapp.StepUpTOTP {
		_, err := s.d.Proofs.StepUp(ctx, actx, a.UserID.String(), a.SessionID, authapp.StepUpProof{TOTP: in.TOTP})
		return nil, false, err
	}
	way, err := s.wayFor(ctx, a, method)
	if err != nil {
		return nil, false, err
	}
	if !in.SetUp || !way.setsUpHere() {
		needed := &TwoFactorNeeded{Way: way}
		if needed.AnotherOwnerCan, err = s.d.Proofs.AnotherOwnerHasCode(ctx, a.TenantID.String(), a.UserID.String()); err != nil {
			return nil, false, err
		}
		return nil, false, needed
	}
	codes, activated, err = s.d.Proofs.EnableMFAWithProof(ctx, actx, a.UserID.String(), a.SessionID, authapp.SetupProof{}, in.SetupToken, in.TOTP)
	if errors.Is(err, authapp.ErrMFACodeInvalid) {
		return nil, false, authapp.ErrStepUpFailed
	}
	return codes, activated, err
}

// write turns the draft on, unless the platform switched owners' setup off
// meanwhile.
func (s *Service) write(ctx context.Context, turnOn ssodraft.TurnOn) (*ssodraft.TurnedOn, error) {
	if err := s.allowedByPlatform(ctx); err != nil {
		return nil, err
	}
	turnOn.Now = time.Now()
	turnOn, err := s.answeredAhead(ctx, turnOn)
	if err != nil {
		return nil, err
	}
	done, err := s.d.TurnOns.TurnOn(ctx, turnOn)
	// The transaction reads the switch again, so one that went off since wins.
	if errors.Is(err, organizationsetup.ErrSetByPlatform) {
		return nil, ErrSetByPlatform
	}
	return done, err
}

// turnedOn is the view of the connection that was just written. A read that
// fails does not undo it: the answer then has what the draft said.
func (s *Service) turnedOn(ctx context.Context, a Actor, done *ssodraft.TurnedOn) *Connection {
	d := done.Facts.Draft
	out := &Connection{
		ID: done.ConnectionID.String(), Provider: string(d.Provider), Name: d.Provider.Label(),
		DirectoryID: d.DirectoryID, ClientID: d.ClientID, On: true, SetBy: SetByOrganization,
		ClientSecretExpiresOn: d.SecretExpiresOn,
	}
	own, err := s.d.Store.Connections(ctx, a.TenantID)
	if err != nil {
		s.log.Error("read the connection that was turned on", "error", logger.SanitizeError(err))
		return out
	}
	for _, c := range own.Connections {
		if c.ID != done.ConnectionID {
			continue
		}
		u, err := s.usage(ctx, a.TenantID, c.ID)
		if err != nil {
			s.log.Error("count who can use the connection that was turned on", "error", logger.SanitizeError(err))
			u = identityprovider.ConnectionUsage{}
		}
		view := connectionView(c, u)
		return &view
	}
	return out
}

func (s *Service) recordTurnOn(ctx context.Context, a Actor, done *ssodraft.TurnedOn, c *Connection, actx auditapp.AuditContext) {
	actx.TenantID = a.TenantID.String()
	d := done.Facts.Draft
	action, message := auditdom.ActionSSOIdentityProviderUpdated, "An owner turned on a changed sign-in connection"
	if done.Created {
		action, message = auditdom.ActionSSOIdentityProviderCreated, "An owner turned on a sign-in connection"
	}
	event := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeIdentityProvider, done.ConnectionID.String()).
		WithResourceName(c.Name).
		WithSeverity(auditdom.SeverityCritical).
		WithMessage(message).
		WithMetadata("provider", string(d.Provider)).
		WithMetadata("client_id", d.ClientID).
		WithMetadata("prepared_by", d.PreparedBy.String()).
		WithMetadata("tested_by", d.Test.By.String()).
		WithMetadata("tested_at", d.Test.At.UTC().Format(time.RFC3339)).
		WithMetadata("second_factor", string(authapp.StepUpTOTP))
	if d.DirectoryID != "" {
		event = event.WithMetadata("directory_id", d.DirectoryID)
	} else {
		event = event.WithMetadata("workspace_domain", d.Test.WorkspaceDomain)
	}
	if done.Facts.Replaces != nil {
		event = event.WithMetadata("replaces", done.Facts.Replaces.ClientID)
	}
	s.audit(ctx, actx, event)
}
