package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type adminList struct {
	admin.Repository
	list []*admin.AdminUser
	err  error
}

func (a adminList) ListActive(context.Context) ([]*admin.AdminUser, error) { return a.list, a.err }

type mailStub struct {
	configured bool
	err        error
	to         []string
	subject    string
}

func (m *mailStub) IsConfigured() bool { return m.configured }

func (m *mailStub) SendReport(_ context.Context, _ string, to []string, subject, _ string) error {
	m.to, m.subject = to, subject
	return m.err
}

func oneAdmin(t *testing.T) []*admin.AdminUser {
	t.Helper()
	u, err := admin.NewAdminUser("root@example.com", "Root", admin.AdminRoleSuperAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	return []*admin.AdminUser{u}
}

// The e-mail channel says what happened to the message.
func TestSystemMailerDeliverAdmins(t *testing.T) {
	ctx := context.Background()
	mk := func(a adminList, m *mailStub) systemMailer {
		return systemMailer{admins: a, email: m, log: logger.NewNop()}
	}

	ok := &mailStub{configured: true}
	if err := mk(adminList{list: oneAdmin(t)}, ok).DeliverAdmins(ctx, "Disk\r\nBcc: x", "b"); err != nil {
		t.Fatal(err)
	}
	if len(ok.to) != 1 || strings.ContainsAny(ok.subject, "\r\n") {
		t.Fatalf("sent %+v", ok)
	}

	refused := &mailStub{configured: true, err: errors.New("550 root@example.com unknown")}
	err := mk(adminList{list: oneAdmin(t)}, refused).DeliverAdmins(ctx, "s", "b")
	if err == nil || errors.Is(err, adminnotice.ErrNoChannel) || strings.Contains(err.Error(), "example.com") {
		t.Fatalf("refused: %v", err)
	}
	if err := mk(adminList{list: oneAdmin(t)}, &mailStub{}).DeliverAdmins(ctx, "s", "b"); !errors.Is(err, adminnotice.ErrNoChannel) {
		t.Fatalf("mail off: %v", err)
	}
	if err := mk(adminList{}, &mailStub{configured: true}).DeliverAdmins(ctx, "s", "b"); !errors.Is(err, adminnotice.ErrNoChannel) {
		t.Fatalf("no administrator: %v", err)
	}
	if err := mk(adminList{err: errors.New("db")}, &mailStub{configured: true}).DeliverAdmins(ctx, "s", "b"); err == nil || errors.Is(err, adminnotice.ErrNoChannel) {
		t.Fatalf("list failed: %v", err)
	}
}

// With neither mail nor webhook a message counts as not delivered.
func TestAdminDelivererWithoutChannels(t *testing.T) {
	d := newAdminDeliverer(&config.Config{}, &Repositories{}, &Services{}, logger.NewNop())
	if err := d.DeliverAdmins(context.Background(), "s", "b"); !errors.Is(err, adminnotice.ErrNoChannel) {
		t.Fatalf("err = %v", err)
	}
}
