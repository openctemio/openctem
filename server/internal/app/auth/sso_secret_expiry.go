package auth

// Client secret expiry of OIDC identity providers (spec:
// server/docs/specs/identity-provider-sign-in.md, R9 to R11). A provider ends
// a client secret on a date only it knows; an administrator enters that day and
// the owners are told before sign-in stops. The day informs, it never blocks.

import (
	"context"
	"fmt"
	"strings"
	"time"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// secretExpirySweepPage is how many providers the sweep reads per page.
const secretExpirySweepPage = 200

// ErrSecretExpiryInvalid is a client secret expiry that is not a day.
var ErrSecretExpiryInvalid = fmt.Errorf("%w: the expiry must be a day such as 2027-01-31", identityproviderdom.ErrInvalidConfig)

// parseSecretExpiry reads a day; empty is no day.
func parseSecretExpiry(raw string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil //nolint:nilnil // no day entered
	}
	day, err := time.Parse(time.DateOnly, raw)
	if err != nil || day.Year() < 2000 || day.Year() > 2200 {
		return nil, ErrSecretExpiryInvalid
	}
	return &day, nil
}

// SetSecretExpiryAlerts wires the client-secret expiry sweep.
func (s *SSOService) SetSecretExpiryAlerts(store identityproviderdom.SecretExpiryStore, owners SAMLCertOwners, inApp SSOChangeInAppNotifier) {
	s.secretExpiryStore = store
	s.secretExpiry.owners, s.secretExpiry.inApp = owners, inApp
}

// SetSecretExpiryMailer also e-mails the owners (system SMTP).
func (s *SSOService) SetSecretExpiryMailer(m SAMLCertExpiryMailer) { s.secretExpiry.mailer = m }

// SweepSecretExpiry tells the owners of every organization whose active OIDC
// provider has a client secret that reaches a new notice level (30, 7, 1 days,
// expired), once per level per secret. It returns how many notices were sent.
func (s *SSOService) SweepSecretExpiry(ctx context.Context, now time.Time) (int, error) {
	if s.secretExpiryStore == nil || s.secretExpiry.owners == nil {
		return 0, nil
	}
	until := now.UTC().AddDate(0, 0, samlCertNoticeDays[0])
	sent, after := 0, ""
	for {
		recs, err := s.secretExpiryStore.ListExpiringSecrets(ctx, until, after, secretExpirySweepPage)
		if err != nil {
			return sent, err
		}
		for _, rec := range recs {
			if s.sweepSecret(ctx, rec, now) {
				sent++
			}
		}
		if len(recs) < secretExpirySweepPage {
			return sent, nil
		}
		after = recs[len(recs)-1].ID
	}
}

// sweepSecret sends one provider's notice when it reached a new level. A
// notice nobody could be told is tried again at the next sweep.
func (s *SSOService) sweepSecret(ctx context.Context, rec identityproviderdom.SecretExpiryRecord, now time.Time) bool {
	level := secretNoticeFor(rec.ExpiresOn, now)
	if level < 0 || (rec.NoticeDays != nil && *rec.NoticeDays <= level) {
		return false
	}
	tenantID, err := shared.IDFromString(rec.TenantID)
	if err != nil {
		s.logger.Error("client secret expiry: bad organization id", "provider_id", rec.ID)
		return false
	}
	owners, err := s.secretExpiry.owners.ListActiveOwners(ctx, tenantID)
	if err != nil {
		s.logger.Error("list owners for client secret notice", "tenant_id", rec.TenantID, "error", err)
		return false
	}
	orgName := unnamedOrganization
	if t, terr := s.tenantRepo.GetByID(ctx, tenantID); terr == nil && t != nil {
		orgName = t.Name()
	}
	s.secretExpiry.tell(ctx, tenantID, owners, secretExpiryNotice(rec, orgName, level), s.logger)
	if err := s.secretExpiryStore.SetSecretExpiryNotice(ctx, rec.TenantID, rec.ID, level); err != nil {
		s.logger.Error("record client secret notice", "tenant_id", rec.TenantID, "error", err)
	}
	return true
}

// secretNoticeFor is the notice level of a day. The secret still works on that
// day, so "has expired" waits until it is over.
func secretNoticeFor(day, now time.Time) int {
	level := samlCertNoticeFor(day, now)
	if level == 0 && now.Before(day.AddDate(0, 0, 1)) {
		return 1
	}
	return level
}

func secretExpiryNotice(rec identityproviderdom.SecretExpiryRecord, orgName string, level int) expiryNotice {
	n := expiryNotice{resourceType: "identity_provider"}
	date, expires := notifymsg.Date(rec.ExpiresOn), rec.ExpiresOn.UTC().Format(time.RFC3339)
	if level == 0 {
		n.msg = notificationdom.Msg("sso.secret_expired", "org", orgName, "name", rec.Name, "expires_at", expires)
		n.title = "Identity provider client secret expired"
		n.body = fmt.Sprintf("The client secret of %q, the identity provider of %s, expired on %s. "+
			"Sign-in through it fails until a new secret is entered.", rec.Name, orgName, date)
		return n
	}
	n.msg = notificationdom.Msg("sso.secret_expiring", "org", orgName, "name", rec.Name, "expires_at", expires, "days", level)
	n.title = "Client secret expires in " + notifymsg.Counted(level, "day", "days")
	n.body = fmt.Sprintf("The client secret of %q, the identity provider of %s, expires on %s. "+
		"Create a new secret at the provider and have it entered before then, or sign-in through it stops.", rec.Name, orgName, date)
	return n
}
