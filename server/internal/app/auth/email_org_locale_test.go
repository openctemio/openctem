package auth

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	emaildom "github.com/openctemio/openctem/server/pkg/email"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A mail about one organization is written in the language the recipient
// chose. Somebody who chose none gets the language of that organization, also
// when they belong to several with different languages.
func TestOrganizationNoticesUseThatOrganizationLanguage(t *testing.T) {
	noLang := mkUser(t, "none@example.com", "")
	enUser := mkUser(t, "en@example.com", "en")
	viOrg := mkTenant(t, "vi-org", "vi")
	enOrg := mkTenant(t, "en-org", "en")
	r := NewRepoEmailLocaleResolver(
		&fakeUsers{byEmail: map[string]*user.User{"none@example.com": noLang, "en@example.com": enUser}},
		&fakeTenants{byID: map[string]*tenant.Tenant{viOrg.ID().String(): viOrg, enOrg.ID().String(): enOrg}},
		logger.NewNop())
	ctx := context.Background()
	expires := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	notices := map[string]func(s *EmailService, org, to string){
		"sso change waiting": func(s *EmailService, org, to string) {
			s.NotifySSOChangePending(ctx, org, to, "Linh", "Example Org", "summary")
		},
		"sso connection changed": func(s *EmailService, org, to string) {
			s.NotifySSOConnectionChanged(ctx, org, to, "Linh", "Example Org", ConnectionChange{Action: ConnectionChanged, Provider: ConnectionProviderSAML})
		},
		"sso setup waiting": func(s *EmailService, org, to string) {
			s.NotifySSODraftWaiting(ctx, org, to, "Linh", "Example Org", "Minh", "entra_id")
		},
		"saml certificate": func(s *EmailService, org, to string) {
			s.NotifySAMLCertificateExpiry(ctx, org, to, "Linh", "subject", "message")
		},
		"email relay stopped": func(s *EmailService, org, to string) {
			s.NotifyEmailRelayStopped(ctx, org, to, "Linh", "subject", "message")
		},
		"support access": func(s *EmailService, org, to string) {
			s.NotifySupportAccess(ctx, org, to, "Linh", "subject", "message")
		},
		"ownership transfer": func(s *EmailService, org, to string) {
			s.NotifyOwnershipTransfer(ctx, org, to, "Linh", "subject", "message")
		},
		"ownership invitation": func(s *EmailService, org, to string) {
			s.SendOwnershipInvitation(ctx, org, to, "Linh", "Example Org", expires)
		},
		"ownership transfer request": func(s *EmailService, org, to string) {
			s.SendOwnershipTransferRequest(ctx, org, to, "Linh", "subject", "message")
		},
		"domain managed": func(s *EmailService, org, to string) {
			if err := s.SendDomainManagedEmail(ctx, org, to, "example.com"); err != nil {
				t.Error(err)
			}
		},
	}
	cases := []struct {
		name, to, org, want string
	}{
		{"no own choice, Vietnamese organization", "none@example.com", viOrg.ID().String(), "vi"},
		{"no own choice, English organization", "none@example.com", enOrg.ID().String(), "en"},
		{"own choice beats the organization", "en@example.com", viOrg.ID().String(), "en"},
	}
	for name, send := range notices {
		for _, tc := range cases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				c := &capSender{}
				send(newLocaleService(c, r), tc.org, tc.to)
				waitFor(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.calls == 1 })
				c.mu.Lock()
				defer c.mu.Unlock()
				if got := sentLocale(t, c); got != tc.want {
					t.Errorf("locale = %q, want %q", got, tc.want)
				}
			})
		}
	}
}

// sentLocale reads the language of the captured mail: the template data says
// it, and a mail sent without a template is recognized by its subject.
func sentLocale(t *testing.T, c *capSender) string {
	t.Helper()
	if c.msg != nil {
		if c.msg.Subject == "[App] Accounts on example.com are now managed by your organization" {
			return "en"
		}
		return "vi"
	}
	data, ok := c.data.(emaildom.SecurityNoticeData)
	if !ok {
		t.Fatalf("captured data is %T", c.data)
	}
	return data.LocaleCode()
}
