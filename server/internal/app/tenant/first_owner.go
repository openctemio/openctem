package tenant

// First-owner bootstrap by the platform administrator (RFC-022, owner decision
// 2026-10-02).
//
// The platform administrator must not be able to put a person of its choosing
// into an organization: that would let it read the organization's data through
// an account it controls (its own included: an administrator's account may be
// an ordinary member elsewhere, RFC-134, so the owner is always a new account). So the console may
// create exactly one kind of organization user: the FIRST owner of an
// organization that has no owner. An owner who is suspended still counts: the
// organization and its data are theirs. After that, the owner and its
// administrators add people themselves.
//
// Owner recovery is the one exception: when every owner is suspended (so
// nobody can manage the organization), a super admin may create a new owner
// with an explicit recovery request. It is refused while any owner is active,
// and for a week after the platform blocked an owner who used the account
// (tenantdom.OwnerRecoveryAfterBlock) unless a second platform owner approved
// it. It is
// written to the organization's audit log at critical severity (and to the
// platform admin audit log by the route), and its set-password link goes by
// email only: it is never returned, so the administrator cannot take over an
// organization that has data. An organization that cannot send email cannot
// be recovered this way.
//
// The owner's one-time set-password link:
//   - is emailed when the organization can send email (tenant or system
//     SMTP), and is then never returned to the administrator, even when the
//     send fails (the owner recovers with forgot-password);
//   - is returned once to the administrator only when email cannot be sent
//     at all. That is the one case where handing it over is allowed: without
//     SMTP there is no other way to reach the new owner, and the organization
//     has no one else who could invite them. The administrator never knows a
//     password: the account has none until the owner sets it through the link,
//     so the owner's first sign-in is always with a password they chose.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/serviceaccount"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/password"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// FirstOwnerStore checks for and creates an organization's first owner
// atomically. Implemented by the postgres tenant repository.
type FirstOwnerStore interface {
	OwnerPresence(ctx context.Context, tenantID shared.ID) (tenantdom.OwnerPresence, error)
	// CreateFirstOwnerMembership inserts the owner membership under a lock,
	// returning tenantdom.ErrOrganizationHasOwner when an owner exists (with
	// recovery: when an active owner exists).
	CreateFirstOwnerMembership(ctx context.Context, m *tenantdom.Membership, recovery bool) error
	// CreateApprovedOwnerMembership is CreateFirstOwnerMembership for a recovery
	// that a second platform owner approved; the approval is asked under the lock
	// and held until the insert is committed.
	CreateApprovedOwnerMembership(ctx context.Context, m *tenantdom.Membership, approval tenantdom.OwnerRecoveryApproval) error
	// AnotherMemberUsedAccount reports whether anybody but userID ever used
	// their account as a member of the organization.
	AnotherMemberUsedAccount(ctx context.Context, tenantID, userID shared.ID) (bool, error)
}

// ErrOrganizationInUse is returned when the platform console asks to replace
// the address or the link of an owner who has not set a password, in an
// organization other people have used. The account would open their data, so it
// takes an owner recovery instead.
var ErrOrganizationInUse = fmt.Errorf("%w: other people have already used this organization", shared.ErrConflict)

// onlyInUnusedOrganization refuses when anybody but userID has used the
// organization.
func (s *UserProvisioningService) onlyInUnusedOrganization(ctx context.Context, tenantID, userID shared.ID) error {
	store, err := s.firstOwnerStore()
	if err != nil {
		return err
	}
	used, err := store.AnotherMemberUsedAccount(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	if used {
		return ErrOrganizationInUse
	}
	return nil
}

// ErrOwnerRecoveryNeedsEmail is returned when an owner recovery is requested
// for an organization that cannot send email: the recovery link is never
// handed to the administrator.
var ErrOwnerRecoveryNeedsEmail = fmt.Errorf("%w: owner recovery sends the set-password link by email only, and this organization cannot send email; configure SMTP first", shared.ErrValidation)

func (s *UserProvisioningService) firstOwnerStore() (FirstOwnerStore, error) {
	store, ok := s.tenants.(FirstOwnerStore)
	if !ok {
		return nil, fmt.Errorf("first-owner bootstrap is not supported by this tenant repository")
	}
	return store, nil
}

// CreateFirstOwner creates a password-less account for email and makes it the
// owner of an organization that has no owner, active or suspended. It returns
// tenantdom.ErrOrganizationHasOwner when the organization already has one,
// ErrAccountExists when the email already has an account, and
// ErrEmailDomainNotAllowed when the organization restricts email domains.
func (s *UserProvisioningService) CreateFirstOwner(ctx context.Context, tenantIDStr, email, name string, actx auditapp.AuditContext) (*ProvisionedUser, error) {
	return s.createOwner(ctx, tenantIDStr, email, name, actx, false, nil)
}

// RecoverOwner creates a new owner for an organization whose owners are all
// suspended. The caller must have checked that the actor is a super admin.
// It returns tenantdom.ErrOrganizationHasOwner while any owner is active,
// tenantdom.ErrOwnerBlockedRecently for a week after the platform blocked one
// (RecoverOwnerApproved then), and
// ErrOwnerRecoveryNeedsEmail when the organization cannot send email; the
// set-password link is emailed and never returned.
func (s *UserProvisioningService) RecoverOwner(ctx context.Context, tenantIDStr, email, name string, actx auditapp.AuditContext) (*ProvisionedUser, error) {
	return s.createOwner(ctx, tenantIDStr, email, name, actx, true, nil)
}

// RecoverOwnerApproved is RecoverOwner within OwnerRecoveryAfterBlock of a
// block, with the second platform owner's approval of exactly this recovery
// (OwnerRecoveryApprovalFor). The approval is read again when the owner is
// inserted; one of another organization, address or block does not count.
func (s *UserProvisioningService) RecoverOwnerApproved(ctx context.Context, tenantIDStr, email, name string, approvalID shared.ID, actx auditapp.AuditContext) (*ProvisionedUser, error) {
	return s.createOwner(ctx, tenantIDStr, email, name, actx, true, &approvalID)
}

// HoldOwnerRecoveryFunc checks and holds the approval of an owner recovery
// (tenantdom.OwnerRecoveryApproval) by its id.
type HoldOwnerRecoveryFunc func(ctx context.Context, approvalID, tenantID shared.ID, email string, blockedAt time.Time) (ok bool, release func(), err error)

// SetOwnerRecoveryApprovals wires the console's approvals. Without it no
// approval counts and RecoverOwnerApproved is refused.
func (s *UserProvisioningService) SetOwnerRecoveryApprovals(f HoldOwnerRecoveryFunc) {
	s.holdRecovery = f
}

// recoveryApproval is approval id for a recovery of tenantID, or nil, which
// counts as none.
func (s *UserProvisioningService) recoveryApproval(id, tenantID shared.ID) tenantdom.OwnerRecoveryApproval {
	if s.holdRecovery == nil {
		return nil
	}
	return func(ctx context.Context, email string, blockedAt time.Time) (bool, func(), error) {
		return s.holdRecovery(ctx, id, tenantID, email, blockedAt)
	}
}

// OwnerRecoveryApprovalFor returns when the platform blocked an owner of the
// organization, when that makes an owner recovery now need a second platform
// owner; nil when it needs none.
func (s *UserProvisioningService) OwnerRecoveryApprovalFor(ctx context.Context, tenantID shared.ID) (*time.Time, error) {
	store, err := s.firstOwnerStore()
	if err != nil {
		return nil, err
	}
	presence, err := store.OwnerPresence(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if !errors.Is(presence.Refusal(true), tenantdom.ErrOwnerBlockedRecently) {
		return nil, nil //nolint:nilnil // nil is "no approval needed"
	}
	if s.mailer == nil || !s.mailer.CanDeliverTo(ctx, tenantID.String()) {
		return nil, ErrOwnerRecoveryNeedsEmail // said before anybody is asked to approve
	}
	return presence.BlockedAt, nil
}

func (s *UserProvisioningService) createOwner(ctx context.Context, tenantIDStr, email, name string, actx auditapp.AuditContext, recovery bool, approvalID *shared.ID) (*ProvisionedUser, error) {
	store, err := s.firstOwnerStore()
	if err != nil {
		return nil, err
	}
	tenantID, err := shared.IDFromString(tenantIDStr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || !strings.Contains(email, "@") {
		return nil, fmt.Errorf("%w: a valid email is required", shared.ErrValidation)
	}
	t, err := s.tenants.GetByID(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	// Refuse early, before anything is created, when an owner exists. The
	// insert below checks again under a lock.
	presence, err := store.OwnerPresence(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if err := presence.Refusal(recovery); err != nil && (approvalID == nil || !errors.Is(err, tenantdom.ErrOwnerBlockedRecently)) {
		return nil, err
	}
	if recovery && (s.mailer == nil || !s.mailer.CanDeliverTo(ctx, tenantID.String())) {
		return nil, ErrOwnerRecoveryNeedsEmail
	}
	if !t.TypedSettings().Security.EmailDomainAllowed(email) {
		return nil, ErrEmailDomainNotAllowed
	}

	u, err := s.CreateAccount(ctx, email, name)
	if err != nil {
		return nil, err
	}
	membership, err := tenantdom.NewOwnerMembership(u.ID(), tenantID)
	if err == nil {
		if approvalID != nil {
			err = store.CreateApprovedOwnerMembership(ctx, membership, s.recoveryApproval(*approvalID, tenantID))
		} else {
			err = store.CreateFirstOwnerMembership(ctx, membership, recovery)
		}
	}
	if err != nil {
		s.discardAccount(ctx, u.ID())
		return nil, err
	}

	var result *ProvisionedUser
	if recovery {
		result, err = s.issueRecoveryOwnerLink(ctx, t, u, actx, presence)
	} else {
		result, err = s.issueFirstOwnerLink(ctx, t, u, actx, "Owner account created for %s by a platform administrator")
	}
	if err != nil {
		return nil, err
	}
	result.Membership = membership
	return result, nil
}

// issueRecoveryOwnerLink emails the recovered owner's set-password link (never
// returning it, even when the send fails: the owner then uses forgot-password)
// and writes the critical tenant audit event.
func (s *UserProvisioningService) issueRecoveryOwnerLink(ctx context.Context, t *tenantdom.Tenant, u *userdom.User, actx auditapp.AuditContext, presence tenantdom.OwnerPresence) (*ProvisionedUser, error) {
	token, err := password.GenerateResetToken()
	if err != nil {
		return nil, fmt.Errorf("generate setup token: %w", err)
	}
	expiresAt := s.now().Add(AccountSetupTTL)
	u.SetPasswordResetToken(crypto.HashToken(token), expiresAt)
	if err := s.users.Update(ctx, u); err != nil {
		return nil, fmt.Errorf("store setup token: %w", err)
	}

	result := &ProvisionedUser{User: u, SetupExpiresAt: expiresAt}
	tenantID := t.ID().String()
	if s.mailer == nil {
		result.EmailFailed = true
	} else if err := s.mailer.SendAccountSetupEmail(ctx, tenantID, u.Email(), u.Name(), t.Name(), token, AccountSetupTTL); err != nil {
		s.logger.Error("owner recovery setup email failed; link not returned (owner can use forgot-password)",
			"tenant_id", tenantID, "user_id", u.ID().String())
		result.EmailFailed = true
	} else {
		result.EmailSent = true
	}

	actx.TenantID = tenantID
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionUserCreated, audit.ResourceTypeUser, u.ID().String()).
		WithResourceName(u.Email()).
		WithMessage(fmt.Sprintf("Owner recovery: owner account created for %s by a platform administrator because every owner of the organization is suspended", u.Email())).
		WithMetadata("role", tenantdom.RoleOwner.String()).
		WithMetadata("owner_recovery", true).
		WithMetadata("suspended_owners_present", presence.AllSuspended()).
		WithMetadata("setup_link_emailed", result.EmailSent).
		WithMetadata("setup_link_returned", false).
		WithSeverity(audit.SeverityCritical))
	return result, nil
}

// IssueFirstOwnerSetupLink issues the set-password link of the owner account
// the platform administrator created together with organization t (POST
// /admin/tenants with a new owner_email), under the same delivery rule as
// CreateFirstOwner. u must be a pending-setup account that owns t.
func (s *UserProvisioningService) IssueFirstOwnerSetupLink(ctx context.Context, t *tenantdom.Tenant, u *userdom.User, actx auditapp.AuditContext) (*ProvisionedUser, error) {
	if !u.IsPendingSetup() {
		return nil, ErrNotPendingSetup
	}
	m, err := s.tenants.GetMembership(ctx, u.ID(), t.ID())
	if err != nil {
		return nil, err
	}
	if !m.IsOwner() {
		return nil, ErrNotPendingSetup
	}
	result, err := s.issueFirstOwnerLink(ctx, t, u, actx, "Owner account created for %s with the organization by a platform administrator")
	if err != nil {
		return nil, err
	}
	result.Membership = m
	return result, nil
}

// issueFirstOwnerLink stores a fresh single-use token (hash only) on the
// account and delivers it by the first-owner rule, then writes the tenant
// audit event (the actor is the platform administrator, see actx).
func (s *UserProvisioningService) issueFirstOwnerLink(ctx context.Context, t *tenantdom.Tenant, u *userdom.User, actx auditapp.AuditContext, message string) (*ProvisionedUser, error) {
	result, err := s.issueFirstOwnerToken(ctx, t, u)
	if err != nil {
		return nil, err
	}
	actx.TenantID = t.ID().String()
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionUserCreated, audit.ResourceTypeUser, u.ID().String()).
		WithResourceName(u.Email()).
		WithMessage(fmt.Sprintf(message, u.Email())).
		WithMetadata("role", tenantdom.RoleOwner.String()).
		WithMetadata("bootstrap_owner", true).
		WithMetadata("setup_link_emailed", result.EmailSent).
		WithMetadata("setup_link_returned", result.SetupToken != "").
		WithSeverity(audit.SeverityHigh))
	return result, nil
}

// issueFirstOwnerToken stores a fresh single-use token (hash only) on the
// account, which replaces any earlier one, and delivers it by the first-owner
// rule: emailed when the organization can send email (never returned then,
// even when the send fails), else returned once. It writes no audit event.
// The same Update stores any other change made to u beforehand.
func (s *UserProvisioningService) issueFirstOwnerToken(ctx context.Context, t *tenantdom.Tenant, u *userdom.User) (*ProvisionedUser, error) {
	token, err := password.GenerateResetToken()
	if err != nil {
		return nil, fmt.Errorf("generate setup token: %w", err)
	}
	expiresAt := s.now().Add(AccountSetupTTL)
	u.SetPasswordResetToken(crypto.HashToken(token), expiresAt)
	if err := s.users.Update(ctx, u); err != nil {
		if errors.Is(err, shared.ErrAlreadyExists) {
			return nil, ErrAccountExists
		}
		return nil, fmt.Errorf("store setup token: %w", err)
	}

	result := &ProvisionedUser{User: u, SetupExpiresAt: expiresAt}
	tenantID := t.ID().String()
	switch {
	case s.mailer != nil && s.mailer.CanDeliverTo(ctx, tenantID):
		if err := sendFirstOwnerSetup(ctx, s.mailer, tenantID, u.Email(), u.Name(), t.Name(), token); err != nil {
			// Never fall back to handing the link to the administrator.
			s.logger.Error("first owner setup email failed; link not returned (owner can use forgot-password)",
				"tenant_id", tenantID, "user_id", u.ID().String())
			result.EmailFailed = true
		} else {
			result.EmailSent = true
		}
	default:
		result.SetupToken = token
	}
	return result, nil
}

// ChangePendingOwnerEmail replaces the e-mail address of an organization's
// owner account that the platform console created and that has never been
// used (no password, never signed in), for an organization created with the
// wrong owner address. It returns the account with a new one-time
// set-password link for the new address, delivered by the first-owner rule
// (emailed when the organization can send email, else returned once), and the
// old address.
//
// Rules: the account is an active owner of tenantID (not found otherwise, so
// another organization's account answers like a missing one); it is pending
// setup, not a service account, and belongs to no other organization
// (ErrNotPendingSetup); nobody else has used the organization
// (ErrOrganizationInUse); the new address is a different, valid address the
// organization allows, with no account yet (ErrAccountExists). Every earlier
// set-password link and verification link of the account stops working, and
// so does every unaccepted invitation to the old address in this
// organization. No other member is touched. The audit event names both
// addresses masked, never the link.
func (s *UserProvisioningService) ChangePendingOwnerEmail(ctx context.Context, tenantID, userID shared.ID, newEmail string, actx auditapp.AuditContext) (*ProvisionedUser, string, error) {
	newEmail = userdom.NormalizeEmail(newEmail)
	if newEmail == "" || !strings.Contains(newEmail, "@") {
		return nil, "", fmt.Errorf("%w: a valid email is required", shared.ErrValidation)
	}
	m, err := s.tenants.GetMembership(ctx, userID, tenantID)
	if err != nil {
		return nil, "", err
	}
	if !m.IsOwner() || !m.IsActive() {
		return nil, "", ErrNotPendingSetup
	}
	u, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	if !u.IsPendingSetup() || strings.HasSuffix(u.Email(), "@"+serviceaccount.EmailDomain) {
		return nil, "", ErrNotPendingSetup
	}
	memberships, err := s.tenants.GetUserMembershipsWithStatus(ctx, userID)
	if err != nil {
		return nil, "", fmt.Errorf("list memberships: %w", err)
	}
	for _, other := range append(append([]tenantdom.UserMembership{}, memberships.Active...), memberships.Suspended...) {
		if other.TenantID != tenantID.String() {
			return nil, "", ErrNotPendingSetup
		}
	}
	if err := s.onlyInUnusedOrganization(ctx, tenantID, userID); err != nil {
		return nil, "", err
	}
	oldEmail := u.Email()
	if newEmail == oldEmail {
		return nil, "", fmt.Errorf("%w: this is already the owner's email", shared.ErrValidation)
	}
	t, err := s.tenants.GetByID(ctx, tenantID)
	if err != nil {
		return nil, "", err
	}
	if !t.TypedSettings().Security.EmailDomainAllowed(newEmail) {
		return nil, "", ErrEmailDomainNotAllowed
	}
	if _, err := s.users.GetByEmail(ctx, newEmail); err == nil {
		return nil, "", ErrAccountExists
	} else if !shared.IsNotFound(err) {
		return nil, "", fmt.Errorf("look up account: %w", err)
	}

	// Invitations are found by the account's current address: drop them
	// before it changes.
	if _, err := s.tenants.DeletePendingInvitationsByUserID(ctx, tenantID, userID); err != nil {
		return nil, "", fmt.Errorf("drop invitations: %w", err)
	}
	if err := u.UpdateEmail(newEmail); err != nil {
		return nil, "", err
	}
	if u.Name() == oldEmail {
		u.UpdateProfile(newEmail, u.Phone(), u.AvatarURL())
	}
	u.ClearEmailVerificationToken()
	result, err := s.issueFirstOwnerToken(ctx, t, u)
	if err != nil {
		return nil, "", err
	}
	result.Membership = m

	actx.TenantID = tenantID.String()
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionUserUpdated, audit.ResourceTypeUser, u.ID().String()).
		WithResourceName(safetext.MaskEmails(newEmail)).
		WithMessage(fmt.Sprintf("Owner email changed from %s to %s by a platform administrator before the owner set a password; every earlier setup link stopped working",
			safetext.MaskEmails(oldEmail), safetext.MaskEmails(newEmail))).
		WithMetadata("role", tenantdom.RoleOwner.String()).
		WithMetadata("old_email", safetext.MaskEmails(oldEmail)).
		WithMetadata("new_email", safetext.MaskEmails(newEmail)).
		WithMetadata("setup_link_emailed", result.EmailSent).
		WithMetadata("setup_link_returned", result.SetupToken != "").
		WithSeverity(audit.SeverityHigh))
	return result, oldEmail, nil
}

// ErrSetupLinkEmailAvailable is returned when the platform console asks for a
// hand-over link on an installation that can send email: the link is then
// only ever emailed, never shown to the administrator.
var ErrSetupLinkEmailAvailable = fmt.Errorf("%w: this installation can send email, so the set-password link is emailed and never shown", shared.ErrConflict)

// IssueFirstOwnerHandOverLink replaces the one-time set-password link of an
// organization's owner account that was created by the platform console and
// has never been used, and returns it for the administrator to hand over. It
// exists for installations that cannot send email: the link shown when the
// owner was created is gone (closed, lost or expired after 24 hours) and the
// organization would otherwise stay without a usable owner.
//
// Rules: email delivery off (ErrSetupLinkEmailAvailable otherwise); the
// account is an active owner of tenantID (not found otherwise, so another
// organization's account answers like a missing one); it is pending setup,
// not a service account, and belongs to no other organization
// (ErrNotPendingSetup); nobody else has used the organization
// (ErrOrganizationInUse). The new token replaces the old one, so an earlier link
// stops working. Only the token's hash is stored; the token is returned once
// and written nowhere else (the audit row records that a link was issued,
// never the link).
func (s *UserProvisioningService) IssueFirstOwnerHandOverLink(ctx context.Context, tenantID, userID shared.ID, actx auditapp.AuditContext) (*ProvisionedUser, error) {
	if s.mailer != nil && s.mailer.CanDeliverTo(ctx, tenantID.String()) {
		return nil, ErrSetupLinkEmailAvailable
	}
	m, err := s.tenants.GetMembership(ctx, userID, tenantID)
	if err != nil {
		return nil, err
	}
	if !m.IsOwner() || !m.IsActive() {
		return nil, ErrNotPendingSetup
	}
	u, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !u.IsPendingSetup() || strings.HasSuffix(u.Email(), "@"+serviceaccount.EmailDomain) {
		return nil, ErrNotPendingSetup
	}
	memberships, err := s.tenants.GetUserMembershipsWithStatus(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list memberships: %w", err)
	}
	for _, other := range append(append([]tenantdom.UserMembership{}, memberships.Active...), memberships.Suspended...) {
		if other.TenantID != tenantID.String() {
			return nil, ErrNotPendingSetup
		}
	}
	if err := s.onlyInUnusedOrganization(ctx, tenantID, userID); err != nil {
		return nil, err
	}

	token, err := password.GenerateResetToken()
	if err != nil {
		return nil, fmt.Errorf("generate setup token: %w", err)
	}
	expiresAt := s.now().Add(AccountSetupTTL)
	u.SetPasswordResetToken(crypto.HashToken(token), expiresAt)
	if err := s.users.Update(ctx, u); err != nil {
		return nil, fmt.Errorf("store setup token: %w", err)
	}

	actx.TenantID = tenantID.String()
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionUserUpdated, audit.ResourceTypeUser, u.ID().String()).
		WithResourceName(u.Email()).
		WithMessage(fmt.Sprintf("New set-password link for the owner %s issued by a platform administrator and shown to them once (this installation cannot send email)", u.Email())).
		WithMetadata("setup_link_emailed", false).
		WithMetadata("setup_link_returned", true).
		WithSeverity(audit.SeverityHigh))
	return &ProvisionedUser{User: u, Membership: m, SetupToken: token, SetupExpiresAt: expiresAt}, nil
}

// firstOwnerSetupMailer is a mailer that words the set-password mail for the
// first owner of an organization just created for them.
type firstOwnerSetupMailer interface {
	SendFirstOwnerSetupEmail(ctx context.Context, tenantID, recipientEmail, recipientName, teamName, token string, expiresIn time.Duration) error
}

// sendFirstOwnerSetup sends the first owner's set-password link, worded for a
// new organization when the mailer can (the same link and checks either way).
func sendFirstOwnerSetup(ctx context.Context, m AccountSetupMailer, tenantID, to, name, team, token string) error {
	if fm, ok := m.(firstOwnerSetupMailer); ok {
		return fm.SendFirstOwnerSetupEmail(ctx, tenantID, to, name, team, token, AccountSetupTTL)
	}
	return m.SendAccountSetupEmail(ctx, tenantID, to, name, team, token, AccountSetupTTL)
}
