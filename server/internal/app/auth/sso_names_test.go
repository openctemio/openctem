package auth

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// dirtyName is a name somebody chose to mislead: markup, a right-to-left
// override and far too long.
var dirtyName = "<b>Name</b>\u202egnp.exe\r\n" + strings.Repeat("x", 300)

func cleanText(t *testing.T, what, s string) {
	t.Helper()
	if strings.ContainsRune(s, '\u202e') {
		t.Errorf("%s carries a direction character: %q", what, s)
	}
	if strings.Contains(s, strings.Repeat("x", 121)) {
		t.Errorf("%s carries a very long name", what)
	}
}

type namedTenant struct {
	tenantdom.Repository
	name string
}

func (r namedTenant) GetByID(_ context.Context, id shared.ID) (*tenantdom.Tenant, error) {
	return tenantdom.Reconstitute(id, r.name, "org", "", "", nil, "u", time.Time{}, time.Time{}), nil
}

// textMail keeps every text the notices hand to the mailer.
type textMail struct {
	SSOChangeMailer
	texts []string
}

func (m *textMail) NotifySSODraftWaiting(_ context.Context, _, _, name, organization, preparedBy, _ string) {
	m.texts = append(m.texts, name, organization, preparedBy)
}

func (m *textMail) NotifySSOConnectionChanged(_ context.Context, _, _, name, organization string, c ConnectionChange) {
	m.texts = append(m.texts, name, organization, c.Name)
}

func TestSignInNotices_CleanNames(t *testing.T) {
	owner := ssochange.OwnerContact{UserID: shared.NewID(), Email: "linh@example.com", Name: dirtyName}
	other := ssochange.OwnerContact{UserID: shared.NewID(), Email: "minh@example.com", Name: dirtyName}
	inApp, mail := &failingInApp{}, &textMail{}
	// failingInApp refuses the first notice it is given.
	inApp.tried = 1
	svc := &SSOChangeService{owners: msgSSOOwners{list: []ssochange.OwnerContact{owner, other}},
		tenants: namedTenant{name: dirtyName}, inApp: inApp, mailer: mail, logger: logger.NewNop()}
	n := DraftNotice{TenantID: shared.NewID(), Provider: "entra_id", PreparedBy: other.UserID,
		PreparedByName: dirtyName, ActorID: owner.UserID}

	svc.DraftWaiting(context.Background(), n)
	svc.DraftSentBack(context.Background(), n)
	svc.ConnectionChanged(context.Background(), ConnectionChange{TenantID: n.TenantID, Action: ConnectionTurnedOn,
		Provider: "entra_id", Name: dirtyName, ActorEmail: "linh@example.com"})

	if len(mail.texts) == 0 || len(inApp.got) == 0 {
		t.Fatalf("mail %d, in app %d", len(mail.texts), len(inApp.got))
	}
	for _, s := range mail.texts {
		cleanText(t, "a mail", s)
	}
	for _, x := range inApp.got {
		cleanText(t, "an in-app title", x.Title)
		cleanText(t, "an in-app text", x.Body)
	}
}

func TestSetupCodeMails_CleanNames(t *testing.T) {
	sent := &capSender{}
	svc := NewEmailService(sent, config.SMTPConfig{BaseURL: "https://app.example.com"}, "OpenCTEM", logger.NewNop())
	ctx := context.Background()
	if err := svc.SendSetupCodeEmail(ctx, "a@example.com", "A", dirtyName, "123456"); err != nil {
		t.Fatal(err)
	}
	subject, body := renderCaptured(t, sent)
	cleanText(t, "the code mail subject", subject)
	cleanText(t, "the code mail", body)

	if err := svc.SendSetupCodeIssuedEmail(ctx, "a@example.com", dirtyName, dirtyName); err != nil {
		t.Fatal(err)
	}
	subject, body = renderCaptured(t, sent)
	cleanText(t, "the issued mail subject", subject)
	cleanText(t, "the issued mail", body)
}
