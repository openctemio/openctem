package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/domain/participation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	emaildom "github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type captureSender struct {
	emaildom.NoOpSender
	to       string
	template emaildom.Template
	subject  string
	body     string
	n        int
}

func (c *captureSender) IsConfigured() bool { return true }
func (c *captureSender) SendTemplate(_ context.Context, to string, tmpl emaildom.Template, data any) error {
	s, b, err := emaildom.NewTemplateEngine().Render(tmpl, data)
	c.to, c.template, c.subject, c.body, c.n = to, tmpl, s, b, c.n+1
	return err
}

type fixedLocale string

func (l fixedLocale) LocaleForEmail(context.Context, string, string) string { return string(l) }

func (l fixedLocale) LocaleForUser(context.Context, string, string) string { return string(l) }

type badRelay struct{}

func (badRelay) GetTenantSMTPConfig(context.Context, string) (*emaildom.Config, error) {
	return nil, errors.New("relay unusable")
}

func workMailFixture() (*EmailService, *captureSender, workmail.Mail) {
	c := &captureSender{}
	s := NewEmailService(c, config.SMTPConfig{BaseURL: "https://console.example.com/"}, "OpenCTEM", logger.NewNop())
	org := shared.NewID()
	m := workmail.Mail{TenantID: org, To: "lan@example.com", Organization: "Example <Org>", Total: 13, More: 10,
		Counts: map[workmail.Kind]int{workmail.KindOverdue: 1, workmail.KindAssigned: 12},
		Links: []workmail.Link{
			{Kind: workmail.KindOverdue, Item: participation.ItemTask, ItemID: shared.NewID()},
			{Kind: workmail.KindAssigned, Item: participation.ItemFinding, ItemID: shared.NewID()},
			{Kind: workmail.KindAssigned, Item: participation.ItemFinding, ItemID: shared.NewID()},
		}}
	return s, c, m
}

// R2, R3, R6: counts and plain page links that name the organization.
func TestSendWorkMail_SaysWhatHappenedAndLinks(t *testing.T) {
	s, c, m := workMailFixture()
	if err := s.SendWorkMail(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if c.to != "lan@example.com" || c.subject != "13 updates for you in Example <Org>" {
		t.Errorf("to %q subject %q", c.to, c.subject)
	}
	for _, want := range []string{
		"1 item is overdue", "12 items were assigned to you", "and 10 more", "Example &lt;Org&gt;",
		"https://console.example.com/remediation/tasks/" + m.Links[0].ItemID.String() + "?org=" + m.TenantID.String(),
		"https://console.example.com/findings/" + m.Links[1].ItemID.String() + "?org=" + m.TenantID.String(),
		"https://console.example.com/my-work?org=" + m.TenantID.String(),
	} {
		if !strings.Contains(c.body, want) {
			t.Errorf("body lacks %q", want)
		}
	}
	for _, href := range regexp.MustCompile(`href="([^"]+)"`).FindAllStringSubmatch(c.body, -1) {
		if !regexp.MustCompile(`^https://console\.example\.com/(findings/|remediation/tasks/|my-work|settings/me/notifications)[0-9a-f-]*\?org=[0-9a-f-]+$`).MatchString(href[1]) {
			t.Errorf("a link that is not a plain page of the console: %s", href[1])
		}
	}
}

func TestSendWorkMail_OneUpdateAndVietnamese(t *testing.T) {
	s, c, m := workMailFixture()
	m.Total, m.More, m.Counts, m.Links = 1, 0, map[workmail.Kind]int{workmail.KindOverdue: 1}, m.Links[:1]
	if err := s.SendWorkMail(context.Background(), m); err != nil || c.subject != "1 update for you in Example <Org>" {
		t.Errorf("%q %v", c.subject, err)
	}
	s.SetLocaleResolver(fixedLocale("vi"))
	if err := s.SendWorkMail(context.Background(), m); err != nil || c.subject != "1 cập nhật cho bạn ở Example <Org>" || !strings.Contains(c.body, "1 mục đã quá hạn") {
		t.Errorf("%q %v", c.subject, err)
	}
}

// R13: an organization's own mail server that cannot be used is never
// replaced by the platform's.
func TestWorkMail_OwnRelayIsNeverReplaced(t *testing.T) {
	s, c, m := workMailFixture()
	if !s.Ready(context.Background(), m.TenantID) {
		t.Error("the platform's server is not ready")
	}
	s.SetTenantSMTPResolver(badRelay{})
	if s.Ready(context.Background(), m.TenantID) {
		t.Error("ready with an unusable relay")
	}
	if err := s.SendWorkMail(context.Background(), m); err == nil || c.n != 0 {
		t.Errorf("sent %d through the platform (%v)", c.n, err)
	}
}

// A send error tells a refused address from a failing server, and never holds
// the person's address: it is logged.
func TestWorkMailError_KindAndNoAddress(t *testing.T) {
	if workMailError(nil, "lan@example.com") != nil {
		t.Error("an error without one")
	}
	refused := fmt.Errorf("%w: %w", emaildom.ErrRecipientRefused, errors.New("550 5.1.1 <Lan@example.com>: no such user"))
	server := errors.New("failed to set recipient lan@example.com: 554 5.7.1 <lan@example.com>: relay access denied")
	for err, mailbox := range map[error]bool{refused: true, server: false} {
		got := workMailError(err, "lan@example.com")
		if errors.Is(got, workmail.ErrMailbox) != mailbox || strings.Contains(strings.ToLower(got.Error()), "lan@") {
			t.Errorf("%q: about the address %v, want %v and no address in it", got, errors.Is(got, workmail.ErrMailbox), mailbox)
		}
	}
}

// The e-mail about an AI check: counts, the reason and a link that needs a
// sign-in, in the person's language.
func TestSendCheckMail(t *testing.T) {
	s, c, m := workMailFixture()
	check := shared.NewID()
	if err := s.SendCheckMail(context.Background(), workmail.CheckMail{TenantID: m.TenantID, CheckID: check, To: m.To, Organization: "Example", Event: "stands_still", Reason: "limit", Answered: 900, Total: 13000}); err != nil {
		t.Fatal(err)
	}
	if c.n != 1 || c.to != m.To || c.template != emaildom.TemplateAICheck || !strings.Contains(c.body, "https://console.example.com/") || !strings.Contains(c.body, "/ai-work/"+check.String()) {
		t.Fatalf("%+v", c)
	}
}

// Like the other mails about work, it never goes through the platform's relay
// when the organization's own cannot be used.
func TestSendCheckMail_NeverFallsBack(t *testing.T) {
	platform := &recSender{}
	s := newRelayTestService(platform, &relayStub{err: emaildom.ErrTenantRelayUnusable})
	err := s.SendCheckMail(context.Background(), workmail.CheckMail{TenantID: shared.NewID(), CheckID: shared.NewID(), To: "a@example.com", Organization: "Example", Event: "finished"})
	if !errors.Is(err, emaildom.ErrTenantRelayUnusable) || platform.count() != 0 {
		t.Fatalf("err = %v, %d mails through the platform's relay", err, platform.count())
	}
}
