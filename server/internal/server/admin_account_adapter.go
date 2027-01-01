package server

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// adminAccountDirectory lets the admin console (RFC-022) check an account's
// password for its own sign-in and provision the users-table account a new
// platform administrator signs in with. The console owns the second factor
// and the admin_users link; everything about the account itself stays with
// AuthService.
type adminAccountDirectory struct {
	auth *authapp.AuthService
}

var _ adminconsole.AccountDirectory = adminAccountDirectory{}

func (d adminAccountDirectory) VerifyPassword(ctx context.Context, email, password string, client adminconsole.ClientInfo) (*adminconsole.SignedInUser, error) {
	u, err := d.auth.VerifyConsolePassword(ctx, email, password, client.IP, client.UserAgent, client.DeviceToken)
	switch {
	case err == nil:
	case errors.Is(err, authapp.ErrAccountLocked):
		return nil, admin.ErrAccountLocked
	default:
		// Wrong password, unknown email, suspended or not a local account:
		// one answer.
		return nil, admin.ErrInvalidCredentials
	}
	return &adminconsole.SignedInUser{UserID: u.ID(), Email: u.Email(), Name: u.Name(), Active: u.IsActive()}, nil
}

func (d adminAccountDirectory) RecordSignIn(ctx context.Context, userID shared.ID, client adminconsole.ClientInfo) string {
	return d.auth.RecordConsoleSignIn(ctx, userID, client.IP, client.DeviceToken)
}

func (d adminAccountDirectory) RecordPasswordFailure(ctx context.Context, userID shared.ID, client adminconsole.ClientInfo) {
	d.auth.RecordConsolePasswordFailure(ctx, userID, client.IP, client.DeviceToken)
}

func (d adminAccountDirectory) CreateInvitedAccount(ctx context.Context, email, name string, ttl time.Duration) (shared.ID, adminconsole.Invitation, error) {
	acc, err := d.auth.CreateInvitedAccount(ctx, email, name, ttl)
	if err != nil {
		if errors.Is(err, authapp.ErrEmailAlreadyExists) {
			return shared.ID{}, adminconsole.Invitation{}, admin.ErrEmailHasAccount
		}
		return shared.ID{}, adminconsole.Invitation{}, err
	}
	return acc.User.ID(), adminconsole.Invitation{Token: acc.SetupToken, ExpiresAt: acc.ExpiresAt}, nil
}

var _ adminconsole.PromotionAccounts = adminAccountDirectory{}

func toPromotionAccount(u *userdom.User, twoStep bool) *adminconsole.PromotionAccount {
	return &adminconsole.PromotionAccount{
		UserID: u.ID(), Email: u.Email(), Name: u.Name(),
		CanSignIn: u.IsActive(), EmailVerified: u.EmailVerified(), TwoStepOn: twoStep,
	}
}

func (d adminAccountDirectory) PromotionAccountByEmail(ctx context.Context, email string) (*adminconsole.PromotionAccount, error) {
	u, twoStep, err := d.auth.PromotionAccountByEmail(ctx, email)
	if err != nil {
		if shared.IsNotFound(err) {
			return nil, admin.ErrPromotionNoAccount
		}
		return nil, err
	}
	return toPromotionAccount(u, twoStep), nil
}

func (d adminAccountDirectory) PromotionAccountByID(ctx context.Context, userID shared.ID) (*adminconsole.PromotionAccount, error) {
	u, twoStep, err := d.auth.PromotionAccountByID(ctx, userID)
	if err != nil {
		if shared.IsNotFound(err) {
			return nil, admin.ErrPromotionNoAccount
		}
		return nil, err
	}
	return toPromotionAccount(u, twoStep), nil
}

// VerifyAccountCode checks a fresh code from the account's own authenticator
// app (auth.VerifyFreshTOTP: a code once, never a password or a recovery
// code, a wrong one counts toward the account lockout).
func (d adminAccountDirectory) VerifyAccountCode(ctx context.Context, userID shared.ID, code string) error {
	err := d.auth.VerifyFreshTOTP(ctx, userID.String(), "", code)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, authapp.ErrTOTPNotEnrolled):
		return admin.ErrPromotionNeedsTwoStep
	case errors.Is(err, authapp.ErrAccountLocked):
		return admin.ErrAccountLocked
	default:
		return admin.ErrInvalidMFACode
	}
}

// adminPromotionMailer e-mails the accept link of a promotion through the
// platform's system SMTP.
type adminPromotionMailer struct {
	email *authapp.EmailService
}

var _ adminconsole.PromotionMailer = adminPromotionMailer{}

func (m adminPromotionMailer) CanDeliver(context.Context) bool {
	return m.email != nil && m.email.CanDeliverSystem()
}

func (m adminPromotionMailer) PromotionURL(token string) string {
	if m.email == nil {
		return ""
	}
	return m.email.AdminPromotionURL(token)
}

func (m adminPromotionMailer) SendAdminPromotion(ctx context.Context, email, name, requestedBy string, role admin.AdminRole, token string, expiresIn time.Duration) error {
	if m.email == nil {
		return errors.New("platform e-mail is not available")
	}
	return m.email.SendAdminPromotionEmail(ctx, email, name, requestedBy, adminconsole.RoleLabel(role), token, time.Now().Add(expiresIn))
}

// adminInvitationMailer delivers a new administrator's set-password link
// through the platform's system SMTP.
type adminInvitationMailer struct {
	email *authapp.EmailService
}

var _ adminconsole.InvitationMailer = adminInvitationMailer{}

func (m adminInvitationMailer) CanDeliver(context.Context) bool {
	return m.email != nil && m.email.CanDeliverSystem()
}

func (m adminInvitationMailer) SetupURL(token, email string) string {
	if m.email == nil {
		return ""
	}
	return m.email.AccountSetupURL(token, email)
}

func (m adminInvitationMailer) SendAdminInvitation(ctx context.Context, email, name, token string, expiresIn time.Duration) error {
	if m.email == nil {
		return errors.New("platform e-mail is not available")
	}
	return m.email.SendAdminInvitationEmail(ctx, email, name, token, expiresIn)
}

func (d adminAccountDirectory) AccountActive(ctx context.Context, userID shared.ID) (bool, error) {
	return d.auth.AccountActive(ctx, userID)
}

func (d adminAccountDirectory) ChangePassword(ctx context.Context, userID shared.ID, current, next string) error {
	return d.auth.ChangePassword(ctx, userID.String(), authapp.ChangePasswordInput{CurrentPassword: current, NewPassword: next})
}

// breakGlassChecker tells the main-site sign-in paths whether an account is
// linked to a break-glass administrator (console only). A lookup failure other
// than "no administrator" refuses: the gate fails closed.
type breakGlassChecker struct {
	admins admin.Repository
}

func (c breakGlassChecker) IsBreakGlass(ctx context.Context, userID shared.ID) bool {
	a, err := c.admins.GetByUserID(ctx, userID)
	if err != nil {
		return !errors.Is(err, admin.ErrAdminNotFound)
	}
	return a.IsBreakGlass()
}

// IsPlatformAdmin reports whether the account is linked to an active
// platform administrator (break-glass or regular). A deactivated
// administrator does not count.
func (c breakGlassChecker) IsPlatformAdmin(ctx context.Context, userID shared.ID) (bool, error) {
	a, err := c.admins.GetByUserID(ctx, userID)
	if errors.Is(err, admin.ErrAdminNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return a.IsActive(), nil
}
