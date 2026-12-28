package auth

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	emaildom "github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// SendCheckMail e-mails the person of an AI check, in their language. The links
// need a sign-in.
func (s *EmailService) SendCheckMail(ctx context.Context, m workmail.CheckMail) error {
	org := m.TenantID.String()
	sender, err := s.contentSender(ctx, org)
	if err != nil {
		return err
	}
	if sender == nil || !sender.IsConfigured() {
		return fmt.Errorf("email: no SMTP sender configured")
	}
	return workMailError(sender.SendTemplate(ctx, m.To, emaildom.TemplateAICheck, emaildom.AICheckData{
		Lang:         emaildom.Lang{Locale: s.localeForEmail(ctx, m.To, org)},
		Organization: m.Organization, Event: m.Event, Reason: m.Reason, Answered: m.Answered, Total: m.Total,
		URL:         weblink.Console(s.config.BaseURL, "/ai-work/"+m.CheckID.String(), org),
		SettingsURL: weblink.Console(s.config.BaseURL, "/settings/me/notifications", org),
		AppName:     s.appName, Branding: s.branding,
	}), m.To)
}
