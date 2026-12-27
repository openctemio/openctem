package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	"github.com/openctemio/openctem/server/pkg/domain/participation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	emaildom "github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

var _ workmail.Mailer = (*EmailService)(nil)

// Ready implements workmail.Mailer: there is a mail server for organization
// content. An organization's own relay that cannot be used means no.
func (s *EmailService) Ready(ctx context.Context, tenantID shared.ID) bool {
	sender, err := s.contentSender(ctx, tenantID.String())
	return err == nil && sender != nil && sender.IsConfigured()
}

// SendWorkMail implements workmail.Mailer, in the person's language.
func (s *EmailService) SendWorkMail(ctx context.Context, m workmail.Mail) error {
	sender, err := s.contentSender(ctx, m.TenantID.String())
	if err != nil {
		return err
	}
	if sender == nil || !sender.IsConfigured() {
		return fmt.Errorf("email: no SMTP sender configured")
	}
	org := m.TenantID.String()
	page := func(path string) string { return weblink.Console(s.config.BaseURL, path, org) }
	data := emaildom.WorkUpdateData{
		Lang:         emaildom.Lang{Locale: s.localeForEmail(ctx, m.To, org)},
		Organization: m.Organization, Total: m.Total, More: m.More,
		MyWorkURL: page("/my-work"), SettingsURL: page("/settings/me/notifications"),
		AppName: s.appName, Branding: s.branding,
	}
	for _, k := range workmail.Kinds {
		if m.Counts[k] == 0 {
			continue
		}
		g := emaildom.WorkUpdateGroup{Kind: string(k), Count: m.Counts[k]}
		for i, l := range m.Links {
			if l.Kind != k {
				continue
			}
			path := "/findings/"
			if l.Item == participation.ItemTask {
				path = "/remediation/tasks/"
			}
			g.Links = append(g.Links, emaildom.WorkUpdateLink{Task: l.Item == participation.ItemTask, Number: i + 1, URL: page(path + l.ItemID.String())})
		}
		data.Groups = append(data.Groups, g)
	}
	return workMailError(sender.SendTemplate(ctx, m.To, emaildom.TemplateWorkUpdate, data), m.To)
}

// workMailError is a send error without the person's address, which servers
// repeat in their replies: the error goes to the logs.
func workMailError(err error, to string) error {
	if err == nil {
		return nil
	}
	text := regexp.MustCompile(`(?i)`+regexp.QuoteMeta(to)).ReplaceAllString(err.Error(), "[address]")
	if errors.Is(err, emaildom.ErrRecipientRefused) {
		return fmt.Errorf("%w: %s", workmail.ErrMailbox, text)
	}
	return errors.New(text)
}
