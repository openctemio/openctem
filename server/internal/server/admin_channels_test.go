package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/app/platformemail"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type adminList struct {
	admin.Repository
	list []*admin.AdminUser
	err  error
}

func (a adminList) ListActive(context.Context) ([]*admin.AdminUser, error) { return a.list, a.err }

type mailStub struct {
	err     error
	to      []string
	subject string
}

func (m *mailStub) SendReport(_ context.Context, _ string, to []string, subject, _ string) error {
	m.to, m.subject = to, subject
	return m.err
}

type mailSettings platformemail.Settings

func (m mailSettings) Get(context.Context) (platformemail.Settings, error) {
	return platformemail.Settings(m), nil
}

func oneAdmin(t *testing.T) []*admin.AdminUser {
	t.Helper()
	u, err := admin.NewAdminUser("root@example.com", "Root", admin.AdminRoleSuperAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	return []*admin.AdminUser{u}
}

// Off without a mail server or an administrator; another server or sender is
// another address, another password is not shown as one.
func TestSystemMailerStatus(t *testing.T) {
	ctx := context.Background()
	on := mailSettings{Enabled: true, Host: "mail.example.com", Port: 587, From: "a@example.com"}
	status := func(a adminList, s mailSettings) (on bool, address string, n int) {
		st, err := systemMailer{admins: a, settings: s}.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st.On, st.Address, st.Recipients
	}
	is, addr, n := status(adminList{list: oneAdmin(t)}, on)
	if !is || addr == "" || n != 1 || strings.Contains(addr, "example") {
		t.Fatalf("%v %q %d", is, addr, n)
	}
	if is, a, _ := status(adminList{}, on); is || a != addr {
		t.Fatal("nobody to write to")
	}
	if is, a, _ := status(adminList{list: oneAdmin(t)}, mailSettings{Host: "mail.example.com"}); is || a != "" {
		t.Fatal("mail is off")
	}
	other := on
	other.Host = "mail2.example.com"
	if _, a, _ := status(adminList{list: oneAdmin(t)}, other); a == addr {
		t.Fatal("another mail server is another address")
	}
	if _, err := (systemMailer{admins: adminList{err: errors.New("db")}, settings: on}).Status(ctx); err == nil {
		t.Fatal("a failed read is not off")
	}
}

// The e-mail channel says in a fixed word what happened to the message.
func TestSystemMailerSend(t *testing.T) {
	ctx := context.Background()
	ok := &mailStub{}
	if err := (systemMailer{admins: adminList{list: oneAdmin(t)}, email: ok}).Send(ctx, "Disk\r\nBcc: x", "b"); err != nil {
		t.Fatal(err)
	}
	if len(ok.to) != 1 || strings.ContainsAny(ok.subject, "\r\n") {
		t.Fatalf("sent %+v", ok)
	}
	if err := (systemMailer{admins: adminList{}, email: ok}).Send(ctx, "s", "b"); !errors.Is(err, adminnotice.ErrNoChannel) {
		t.Fatalf("no administrator: %v", err)
	}
	for want, cause := range map[string]error{
		adminnotice.CodeAddressRefused: errors.New("failed to set recipient: 550 root@example.com unknown"),
		adminnotice.CodeSignIn:         errors.New("authentication failed: 535 root@example.com"),
		adminnotice.CodeTooSlow:        fmt.Errorf("%w: %w", email.ErrSendFailed, context.DeadlineExceeded),
		adminnotice.CodeNameNotFound:   fmt.Errorf("smtp host rejected: %w", httpsec.ErrUnresolvable),
		adminnotice.CodeNotAllowed:     fmt.Errorf("smtp host rejected: %w", httpsec.ErrBlockedDestination),
		adminnotice.CodeFailed:         errors.New("root@example.com said no"),
	} {
		err := systemMailer{admins: adminList{list: oneAdmin(t)}, email: &mailStub{err: cause}}.Send(ctx, "s", "b")
		if code, _ := adminnotice.Outcome(err); code != want || strings.Contains(err.Error(), "example.com") {
			t.Errorf("%v: got %v, want %s", cause, err, want)
		}
	}
}

// Without destinations a message counts as not delivered.
func TestAdminDelivererWithoutDestinations(t *testing.T) {
	svc := &Services{}
	svc.initAlertDestinations(&config.Config{}, &Repositories{}, logger.NewNop())
	if err := adminDeliverer(svc).DeliverAdmins(context.Background(), "s", "b"); !errors.Is(err, adminnotice.ErrNoChannel) {
		t.Fatalf("err = %v", err)
	}
	if adminNotifier(svc) != nil {
		t.Fatal("a notifier that does nothing must be nil: callers test for it")
	}
}
