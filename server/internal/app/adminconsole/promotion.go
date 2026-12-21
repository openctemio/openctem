package adminconsole

// Promoting an existing account to platform administrator
// (docs/architecture/admin-promotion.md).
//
// A super admin asks (step-up, a reason, the four-eyes approval for a super
// admin role); the account accepts on the main site with its own sign-in and
// a fresh code from its own authenticator; the console then creates the
// administrator the next time a console path runs (a sign-in of that account,
// the administrators page). Creating the administrator stays on the console
// side: on a split deployment only the console database role writes
// admin_users. A promoted administrator's first console enrolment also needs
// a code from the account's own authenticator, the identity provider's MFA
// never replaces the console second factor for them, and each of their
// console sign-ins is announced to the other administrators.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Promotion audit actions (admin_audit_logs), all high severity.
const (
	ActionPromotionRequested = "console.admin_promotion_requested"
	ActionPromotionAccepted  = "console.admin_promotion_accepted"
	ActionPromotionDeclined  = "console.admin_promotion_declined"
	ActionPromotionCanceled  = "console.admin_promotion_canceled"
	ActionPromotionExpired   = "console.admin_promotion_expired"
	// ActionPromotionLinked: the console created the administrator for an
	// accepted promotion.
	ActionPromotionLinked = "console.admin_promotion_linked"
	// ActionAdminDemoted: a promoted administrator was removed; the account
	// stays a normal user.
	ActionAdminDemoted = "console.admin_demoted"
)

// auditRole is the audit body key of the role a promotion names.
const auditRole = "role"

// PromotionAccount is what the console needs to know about the account a
// promotion names.
type PromotionAccount struct {
	UserID shared.ID
	Email  string
	Name   string
	// CanSignIn is false for a suspended, blocked or erased account.
	CanSignIn bool
	// EmailVerified: the address was confirmed by its inbox owner.
	EmailVerified bool
	// TwoStepOn: the account has an enabled authenticator app (and two-step
	// sign-in is available on the platform).
	TwoStepOn bool
}

// PromotionAccounts is the account side of a promotion, implemented over the
// auth service in the composition root.
type PromotionAccounts interface {
	// PromotionAccountByEmail returns the account with this email
	// (admin.ErrPromotionNoAccount when none).
	PromotionAccountByEmail(ctx context.Context, email string) (*PromotionAccount, error)
	// PromotionAccountByID returns the account (admin.ErrPromotionNoAccount
	// when it is gone).
	PromotionAccountByID(ctx context.Context, userID shared.ID) (*PromotionAccount, error)
	// VerifyAccountCode checks a fresh code from the account's own
	// authenticator app (never a password or a recovery code; a code is
	// accepted once; a wrong one counts toward the account lockout). It
	// answers admin.ErrInvalidMFACode, admin.ErrAccountLocked or
	// admin.ErrPromotionNeedsTwoStep.
	VerifyAccountCode(ctx context.Context, userID shared.ID, code string) error
}

// PromotionMailer e-mails the accept link to the account's own address.
type PromotionMailer interface {
	CanDeliver(ctx context.Context) bool
	// PromotionURL is the main-site page the link opens.
	PromotionURL(token string) string
	SendAdminPromotion(ctx context.Context, email, name, requestedBy string, role admin.AdminRole, token string, expiresIn time.Duration) error
}

// ErrPromotionsUnavailable: promotions are not wired (tests, a plane that
// does not serve them).
var ErrPromotionsUnavailable = errors.New("promoting an existing account is not available")

// ErrPromotionEmailFailed: the accept link could not be e-mailed; the
// promotion was canceled so it cannot be used.
var ErrPromotionEmailFailed = errors.New("the email to the account could not be sent, so nothing was changed")

// SetPromotions wires promotions. Without them the promotion calls answer
// ErrPromotionsUnavailable and nothing else changes.
func (s *Service) SetPromotions(repo admin.PromotionRepository, accounts PromotionAccounts, mailer PromotionMailer) {
	s.promotions = repo
	s.promoAccounts = accounts
	s.promoMailer = mailer
}

// PromotionInput describes a promotion request.
type PromotionInput struct {
	Email  string
	Role   admin.AdminRole
	Reason string
	// BreakGlass is always refused: an emergency account is a new, dedicated
	// local account.
	BreakGlass bool
}

func (s *Service) promotionsReady() error {
	if s.promotions == nil || s.promoAccounts == nil {
		return ErrPromotionsUnavailable
	}
	return nil
}

// promotable refuses an account that cannot be promoted, in plain words.
func promotable(acc *PromotionAccount) error {
	switch {
	case acc == nil:
		return admin.ErrPromotionNoAccount
	case !acc.CanSignIn:
		return admin.ErrPromotionAccountInactive
	case !acc.EmailVerified:
		return admin.ErrPromotionEmailUnverified
	case !acc.TwoStepOn:
		return admin.ErrPromotionNeedsTwoStep
	}
	return nil
}

// CheckPromotion runs every check of RequestPromotion that needs no write and
// returns the account. The handler calls it before asking for the four-eyes
// approval, so no approval is spent on an account that cannot be promoted,
// and the approval names the account ("user:<id>"), never only an address.
func (s *Service) CheckPromotion(ctx context.Context, in PromotionInput) (*PromotionAccount, error) {
	if err := s.promotionsReady(); err != nil {
		return nil, err
	}
	if in.BreakGlass {
		return nil, admin.ErrPromotionBreakGlass
	}
	if !in.Role.IsValid() {
		return nil, shared.NewDomainError("VALIDATION", "role must be super_admin, ops_admin or readonly", shared.ErrValidation)
	}
	if strings.TrimSpace(in.Reason) == "" {
		return nil, admin.ErrPromotionReasonRequired
	}
	if s.promoMailer == nil || !s.promoMailer.CanDeliver(ctx) {
		// The link must reach the account's inbox; it is never shown to
		// the super admin.
		return nil, admin.ErrPromotionNeedsEmail
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if email == "" || !strings.Contains(email, "@") {
		return nil, shared.NewDomainError("VALIDATION", "a valid email is required", shared.ErrValidation)
	}
	acc, err := s.promoAccounts.PromotionAccountByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	if err := promotable(acc); err != nil {
		return nil, err
	}
	if err := s.refuseExistingAdmin(ctx, acc); err != nil {
		return nil, err
	}
	s.sweepPromotions(ctx)
	if _, err := s.promotions.GetPendingForUser(ctx, acc.UserID, s.now()); err == nil {
		return nil, admin.ErrPromotionPending
	} else if !errors.Is(err, admin.ErrPromotionNotFound) {
		return nil, err
	}
	return acc, nil
}

func (s *Service) refuseExistingAdmin(ctx context.Context, acc *PromotionAccount) error {
	if _, err := s.admins.GetByUserID(ctx, acc.UserID); err == nil {
		return admin.ErrUserAlreadyAdmin
	} else if !admin.IsAdminNotFound(err) {
		return err
	}
	if _, err := s.admins.GetByEmail(ctx, acc.Email); err == nil {
		return admin.ErrAdminAlreadyExists
	} else if !admin.IsAdminNotFound(err) {
		return err
	}
	return nil
}

// RequestPromotion asks an existing account to become a platform
// administrator (super admin action; the route adds step-up and, for a super
// admin role, the four-eyes approval). The accept link goes only to the
// account's own address and works for that account only, with a fresh code
// from its own authenticator, within admin.PromotionTTL.
func (s *Service) RequestPromotion(ctx context.Context, actor *admin.AdminUser, in PromotionInput, client ClientInfo) (*admin.Promotion, error) {
	acc, err := s.CheckPromotion(ctx, in)
	if err != nil {
		return nil, err
	}
	token, hash, err := newToken()
	if err != nil {
		return nil, err
	}
	now := s.now()
	p := &admin.Promotion{
		ID: shared.NewID(), UserID: acc.UserID, Email: acc.Email, Role: in.Role,
		TokenHash: hash, Reason: strings.TrimSpace(in.Reason),
		Status: admin.PromotionPending, CreatedAt: now, ExpiresAt: now.Add(admin.PromotionTTL),
	}
	requester := ""
	if actor != nil {
		id := actor.ID()
		p.RequestedBy = &id
		requester = actor.Email()
	}
	if err := s.promotions.Create(ctx, p); err != nil {
		return nil, err
	}
	if err := s.promoMailer.SendAdminPromotion(ctx, acc.Email, acc.Name, requester, in.Role, token, admin.PromotionTTL); err != nil {
		// A promotion nobody was told about must not stay usable.
		if _, derr := s.promotions.Decide(ctx, p.ID, admin.PromotionCanceled, s.now()); derr != nil {
			s.log.Error("cancel undelivered admin promotion", "error", derr)
		}
		s.log.Error("admin promotion email failed", "promotion_id", p.ID.String())
		return nil, ErrPromotionEmailFailed
	}
	s.promotionAudit(ctx, actor, "", ActionPromotionRequested, p, client, map[string]interface{}{
		auditRole: string(p.Role), "expires_at": p.ExpiresAt.UTC().Format(time.RFC3339),
	})
	s.NotifyRosterChange(ctx, actor, RosterAdminPromotion,
		fmt.Sprintf("asked to make the existing account %s a %s (they must accept with their own two-step sign-in within %d hours)",
			acc.Email, roleLabel(in.Role), int(admin.PromotionTTL.Hours())), client)
	return p, nil
}

// ListPromotions lists the promotions waiting for their account, after the
// expiry sweep and after creating the administrators of accepted ones.
func (s *Service) ListPromotions(ctx context.Context) ([]*admin.Promotion, error) {
	if err := s.promotionsReady(); err != nil {
		return nil, err
	}
	s.sweepPromotions(ctx)
	s.linkAcceptedPromotions(ctx, nil)
	return s.promotions.ListPending(ctx, s.now())
}

// CancelPromotion withdraws a waiting promotion (super admin action).
func (s *Service) CancelPromotion(ctx context.Context, actor *admin.AdminUser, id shared.ID, reason string, client ClientInfo) error {
	if err := s.promotionsReady(); err != nil {
		return err
	}
	s.sweepPromotions(ctx)
	p, err := s.promotions.Decide(ctx, id, admin.PromotionCanceled, s.now())
	if err != nil {
		return err
	}
	s.promotionAudit(ctx, actor, "", ActionPromotionCanceled, p, client, addReason(nil, reason))
	s.NotifyRosterChange(ctx, actor, RosterAdminPromotion,
		fmt.Sprintf("withdrew the request to make %s an administrator", p.Email), client)
	return nil
}

// PendingPromotionForUser returns the account's waiting promotion, for the
// main site's banner (admin.ErrPromotionNotFound when there is none). A read
// only: it runs on every page load of the app, and the query already leaves
// out an expired row (the next promotion call records the expiry).
func (s *Service) PendingPromotionForUser(ctx context.Context, userID shared.ID) (*admin.Promotion, error) {
	if err := s.promotionsReady(); err != nil {
		return nil, admin.ErrPromotionNotFound
	}
	return s.promotions.GetPendingForUser(ctx, userID, s.now())
}

// PendingPromotionExpiry is when the account's own waiting promotion ends
// (nil: nothing waits). It is all the app's notice needs, so the session
// bootstrap carries no role, requester or token.
func (s *Service) PendingPromotionExpiry(ctx context.Context, userID shared.ID) (*time.Time, error) {
	if s.promotions == nil {
		return nil, nil // promotions are not set up here, so nothing waits
	}
	return s.promotions.PendingExpiryForUser(ctx, userID, s.now())
}

// AcceptPromotion is the account's yes, on the main site. The token must be
// the e-mailed one of a waiting promotion of this very account (anything else
// is admin.ErrPromotionNotFound), the account must still meet every
// condition, and code must be a fresh one from the account's own
// authenticator. The administrator itself is created on the console side.
func (s *Service) AcceptPromotion(ctx context.Context, userID shared.ID, token, code string, client ClientInfo) (*admin.Promotion, error) {
	if err := s.promotionsReady(); err != nil {
		return nil, admin.ErrPromotionNotFound
	}
	if token == "" {
		return nil, admin.ErrPromotionNotFound
	}
	s.sweepPromotions(ctx)
	hash := hashToken(token)
	now := s.now()
	if _, err := s.promotions.GetPendingByToken(ctx, hash, userID, now); err != nil {
		return nil, err
	}
	acc, err := s.promoAccounts.PromotionAccountByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if err := promotable(acc); err != nil {
		return nil, err
	}
	if err := s.refuseExistingAdmin(ctx, acc); err != nil {
		return nil, err
	}
	if strings.TrimSpace(code) == "" {
		return nil, admin.ErrInvalidMFACode
	}
	if err := s.promoAccounts.VerifyAccountCode(ctx, userID, strings.TrimSpace(code)); err != nil {
		return nil, err
	}
	p, err := s.promotions.DecideByToken(ctx, hash, userID, admin.PromotionAccepted, s.now())
	if err != nil {
		return nil, err
	}
	s.promotionAudit(ctx, nil, acc.Email, ActionPromotionAccepted, p, client, map[string]interface{}{
		auditRole: string(p.Role), "confirmed_by": "account sign-in and a fresh two-step code",
	})
	s.notifyRoster(ctx, nil, acc.Email, RosterAdminPromotion,
		fmt.Sprintf("accepted becoming a %s with their existing account; the console creates the administrator at their first console sign-in",
			roleLabel(p.Role)), client, "on the main site")
	return p, nil
}

// DeclinePromotion is the account's no.
func (s *Service) DeclinePromotion(ctx context.Context, userID shared.ID, token string, client ClientInfo) error {
	if err := s.promotionsReady(); err != nil {
		return admin.ErrPromotionNotFound
	}
	if token == "" {
		return admin.ErrPromotionNotFound
	}
	s.sweepPromotions(ctx)
	p, err := s.promotions.DecideByToken(ctx, hashToken(token), userID, admin.PromotionDeclined, s.now())
	if err != nil {
		return err
	}
	s.promotionAudit(ctx, nil, p.Email, ActionPromotionDeclined, p, client, nil)
	s.notifyRoster(ctx, nil, p.Email, RosterAdminPromotion,
		"declined becoming a platform administrator", client, "on the main site")
	return nil
}

// sweepPromotions expires overdue promotions, with their audit rows and the
// notice. It runs at the start of every promotion call; an expired row can
// never be accepted anyway (every read and decision checks expires_at).
func (s *Service) sweepPromotions(ctx context.Context) {
	if s.promotions == nil {
		return
	}
	expired, err := s.promotions.ExpireDue(ctx, s.now())
	if err != nil {
		s.log.Warn("expire admin promotions", "error", err)
		return
	}
	for _, p := range expired {
		s.promotionAudit(ctx, nil, "", ActionPromotionExpired, p, ClientInfo{}, nil)
		s.notifyRoster(ctx, nil, "", RosterAdminPromotion,
			fmt.Sprintf("the request to make %s an administrator expired without an answer", p.Email), ClientInfo{}, "automatically")
	}
}

// linkAcceptedPromotions creates the administrator of each accepted,
// unlinked promotion (of userID, or all with nil). Each row is claimed in one
// conditional update first, so two console processes never create two
// administrators. An account that can no longer sign in is left for later.
func (s *Service) linkAcceptedPromotions(ctx context.Context, userID *shared.ID) {
	if s.promotions == nil || s.promoAccounts == nil {
		return
	}
	accepted, err := s.promotions.ListAcceptedUnlinked(ctx, userID)
	if err != nil {
		s.log.Warn("list accepted admin promotions", "error", err)
		return
	}
	for _, p := range accepted {
		if err := s.linkPromotion(ctx, p); err != nil {
			s.log.Warn("create the administrator of an accepted promotion", "promotion_id", p.ID.String(), "error", err)
		}
	}
}

func (s *Service) linkPromotion(ctx context.Context, p *admin.Promotion) error {
	acc, err := s.promoAccounts.PromotionAccountByID(ctx, p.UserID)
	if err != nil {
		return err
	}
	if err := promotable(acc); err != nil {
		// Suspended or no longer two-step since accepting: not now.
		return err
	}
	claimed, err := s.promotions.ClaimLink(ctx, p.ID, s.now())
	if err != nil || !claimed {
		return err
	}
	a, err := s.createPromotedAdmin(ctx, p, acc)
	if err != nil {
		if rerr := s.promotions.ReleaseLink(ctx, p.ID); rerr != nil {
			s.log.Error("release admin promotion claim", "error", rerr)
		}
		return err
	}
	s.promotionAudit(ctx, a, "", ActionPromotionLinked, p, ClientInfo{}, map[string]interface{}{auditRole: string(p.Role)})
	s.NotifyRosterChange(ctx, a, RosterAdminAdded,
		fmt.Sprintf("is now a %s (an existing account that accepted the promotion)", roleLabel(p.Role)), ClientInfo{})
	return nil
}

func (s *Service) createPromotedAdmin(ctx context.Context, p *admin.Promotion, acc *PromotionAccount) (*admin.AdminUser, error) {
	if err := s.refuseExistingAdmin(ctx, acc); err != nil {
		return nil, err
	}
	name := acc.Name
	if strings.TrimSpace(name) == "" {
		name = strings.Split(acc.Email, "@")[0]
	}
	a, err := admin.NewAdminUser(acc.Email, name, p.Role, p.RequestedBy)
	if err != nil {
		return nil, err
	}
	if err := s.admins.Create(ctx, a); err != nil {
		return nil, err
	}
	if err := s.admins.LinkUser(ctx, a.ID(), acc.UserID); err != nil {
		if derr := s.admins.Delete(ctx, a.ID()); derr != nil {
			s.log.Error("remove unlinked administrator", "error", derr)
		}
		return nil, err
	}
	if err := s.promotions.SetAdmin(ctx, p.ID, a.ID()); err != nil {
		// The administrator would not count as promoted (no account code at
		// enrolment, no sign-in notice): undo it.
		if derr := s.admins.Delete(ctx, a.ID()); derr != nil {
			s.log.Error("remove administrator of an unrecorded promotion", "error", derr)
		}
		return nil, err
	}
	return a, nil
}

// IsPromotedAdmin reports whether the administrator came from a promotion.
func (s *Service) IsPromotedAdmin(ctx context.Context, a *admin.AdminUser) (bool, error) {
	if s.promotions == nil || a == nil {
		return false, nil
	}
	return s.promotions.IsPromoted(ctx, a.ID())
}

// promotedOrUnknown is IsPromotedAdmin for the sign-in guards: a failed
// lookup counts as promoted, so the stricter rule applies (fail closed).
func (s *Service) promotedOrUnknown(ctx context.Context, a *admin.AdminUser) bool {
	ok, err := s.IsPromotedAdmin(ctx, a)
	if err != nil {
		s.log.Warn("read whether an administrator was promoted", "error", err)
		return true
	}
	return ok
}

// RecordDemotion audits the removal of a promoted administrator (the handler
// removed the admin_users row; the account and its organizations are
// untouched) and tells the other administrators.
func (s *Service) RecordDemotion(ctx context.Context, actor, target *admin.AdminUser, reason string, client ClientInfo) {
	if s.audit != nil && target != nil {
		entry := admin.NewAuditLogBuilder(actor, ActionAdminDemoted).
			Resource("admin_user", ptr(target.ID()), target.Email()).
			Context(client.IP, client.UserAgent).
			Request("", "", addReason(map[string]interface{}{
				auditRole: string(target.Role()), "account_kept": true, "organizations_changed": false,
			}, reason)).
			High().
			Build()
		s.writeAudit(ctx, ActionAdminDemoted, entry)
	}
	if target != nil {
		s.NotifyRosterChange(ctx, actor, RosterAdminRemoved,
			fmt.Sprintf("removed the administrator %s (%s); the account is a normal account again", target.Email(), roleLabel(target.Role())), client)
	}
}

// promotionAudit writes a high audit row about p. actor nil with
// accountEmail: the account acted (main site); both empty: the system.
func (s *Service) promotionAudit(ctx context.Context, actor *admin.AdminUser, accountEmail, action string, p *admin.Promotion, client ClientInfo, meta map[string]interface{}) {
	if s.audit == nil || p == nil {
		return
	}
	if meta == nil {
		meta = map[string]interface{}{}
	}
	meta["promotion_id"] = p.ID.String()
	if p.Reason != "" && action == ActionPromotionRequested {
		meta["reason"] = p.Reason
	}
	entry := admin.NewAuditLogBuilder(actor, action).
		Resource("user", ptr(p.UserID), p.Email).
		Context(client.IP, client.UserAgent).
		Request("", "", meta).
		High().
		Build()
	if actor == nil && accountEmail != "" {
		entry.AdminEmail = accountEmail
	}
	s.writeAudit(ctx, action, entry)
}

// checkAccountCode checks the account code of a promoted administrator's
// enrolment. A wrong code counts toward both lockouts: the account's (in
// VerifyAccountCode) and the administrator's.
func (s *Service) checkAccountCode(ctx context.Context, a *admin.AdminUser, code string, client ClientInfo) error {
	code = strings.TrimSpace(code)
	if code == "" {
		return admin.ErrPromotionAccountCodeRequired
	}
	uid := a.UserID()
	if uid == nil || s.promoAccounts == nil {
		return admin.ErrInvalidMFACode
	}
	if err := s.promoAccounts.VerifyAccountCode(ctx, *uid, code); err != nil {
		s.recordFailure(ctx, a, client, ActionMFAFailed, "wrong or reused account code at enrolment")
		if errors.Is(err, admin.ErrAccountLocked) {
			return admin.ErrAccountLocked
		}
		return admin.ErrInvalidMFACode
	}
	return nil
}
