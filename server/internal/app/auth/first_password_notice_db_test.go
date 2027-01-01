package auth

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/password"
)

type passwordNoticeMail struct {
	SecurityNotifier
	to []string
}

func (m *passwordNoticeMail) NotifyPasswordChanged(_ context.Context, email, _, _ string) {
	m.to = append(m.to, email)
}

type passwordNoticeInApp struct {
	got []notificationdom.NotificationParams
}

func (n *passwordNoticeInApp) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	n.got = append(n.got, p)
	return nil
}

// A password set on an account that was already signing in is told to it by
// mail and in the app. An account that never signed in is setting itself up.
func TestResetPassword_FirstPasswordOnUsedAccountIsTold(t *testing.T) {
	f := newCompanyFixture(t)
	mail, inApp := &passwordNoticeMail{}, &passwordNoticeInApp{}
	f.svc.SetSecurityNotifier(mail)
	f.svc.SetCompanySetupNotices(inApp, nil)
	f.svc.SetManagedSignIn(postgres.NewUserRepository(f.db), nil)

	for _, used := range []bool{true, false} {
		mail.to, inApp.got = nil, nil
		// An account without a password that no provider manages.
		u := f.companyUser()
		org := f.org(u, tenantdom.RoleOwner, false)
		f.exec(`UPDATE user_identities SET source = 'social' WHERE user_id = $1`, u.ID().String())
		f.exec(`UPDATE users SET auth_provider = 'local', last_login_at = CASE WHEN $2 THEN NOW() END WHERE id = $1`, u.ID().String(), used)
		got, err := f.users.GetByID(f.ctx, u.ID())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := password.GenerateResetToken()
		if err != nil {
			t.Fatal(err)
		}
		got.SetPasswordResetToken(crypto.HashToken(raw), time.Now().Add(time.Hour))
		if err := f.users.Update(f.ctx, got); err != nil {
			t.Fatal(err)
		}
		if err := f.svc.ResetPassword(f.ctx, ResetPasswordInput{Token: raw, NewPassword: "First-password-1!"}); err != nil {
			t.Fatalf("used=%v: %v", used, err)
		}
		if !used {
			if len(mail.to) != 0 || len(inApp.got) != 0 {
				t.Errorf("a new account was warned: mail %d, in app %d", len(mail.to), len(inApp.got))
			}
			continue
		}
		if len(mail.to) != 1 || mail.to[0] != u.Email() {
			t.Errorf("mail = %v, want one to the account", mail.to)
		}
		if len(inApp.got) != 1 || inApp.got[0].TenantID != org.ID() || inApp.got[0].AudienceID == nil || *inApp.got[0].AudienceID != u.ID() {
			t.Errorf("in app = %+v, want one for the account in its organization", inApp.got)
		}
	}
}
