package auth

// IdP certificate expiry alerts for per-organization SAML. Design:
// docs/architecture/saml-sso.md, "Certificate expiry".

import (
	"context"
	"crypto/x509"
	"fmt"
	"math"
	"time"

	"github.com/openctemio/openctem/server/pkg/notifymsg"

	"github.com/openctemio/openctem/server/pkg/weblink"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	samldom "github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssochange"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// samlCertNoticeDays are the days-before-expiry at which owners are alerted;
// 0 is the "has expired" alert.
var samlCertNoticeDays = []int{30, 7, 1, 0}

// SAMLCertOwners lists an organization's active owners.
type SAMLCertOwners interface {
	ListActiveOwners(ctx context.Context, tenantID shared.ID) ([]ssochange.OwnerContact, error)
}

// SAMLCertExpiryMailer emails an owner about an expiring IdP certificate.
type SAMLCertExpiryMailer interface {
	NotifySAMLCertificateExpiry(ctx context.Context, organizationID, ownerEmail, ownerName, subject, message string)
}

type samlCertExpiryNotifier struct {
	store samldom.CertificateExpiryStore
	ownerExpiryNotifier
}

// ownerExpiryNotifier tells an organization's active owners, in the app and by
// e-mail, that something their sign-in depends on expires: a SAML certificate
// or a client secret.
type ownerExpiryNotifier struct {
	owners SAMLCertOwners
	inApp  SSOChangeInAppNotifier
	mailer SAMLCertExpiryMailer
}

// expiryNotice is one notice: msg for the app, title and body in English for
// the e-mail.
type expiryNotice struct {
	msg          *notificationdom.Message
	title, body  string
	resourceType string
}

// SetCertExpiryAlerts wires the certificate-expiry sweep: the store it reads
// and marks, the owner list and the in-app notifier.
func (s *SAMLService) SetCertExpiryAlerts(store samldom.CertificateExpiryStore, owners SAMLCertOwners, inApp SSOChangeInAppNotifier) {
	s.expiry.store, s.expiry.owners, s.expiry.inApp = store, owners, inApp
}

// SetCertExpiryMailer also emails the owners (system SMTP).
func (s *SAMLService) SetCertExpiryMailer(m SAMLCertExpiryMailer) { s.expiry.mailer = m }

// CertificateNotAfter is the expiry of a stored IdP certificate (zero when it
// does not parse).
func CertificateNotAfter(certPEM string) time.Time {
	cert, err := parseCertificatePEM(certPEM)
	if err != nil {
		return time.Time{}
	}
	return cert.NotAfter
}

// samlCertNoticeFor is the alert level for a certificate expiring at notAfter:
// the tightest of samlCertNoticeDays it has reached, or -1 when none.
func samlCertNoticeFor(notAfter, now time.Time) int {
	days := int(math.Ceil(notAfter.Sub(now).Hours() / 24))
	level := -1
	for _, d := range samlCertNoticeDays {
		if days <= d {
			level = d
		}
	}
	return level
}

// SweepCertificateExpiry alerts the owners of every organization whose enabled
// SAML IdP certificate reaches a new notice level (30, 7, 1 days, expired),
// once per level per certificate. It returns how many organizations were
// alerted. Without the alerts wired it does nothing.
func (s *SAMLService) SweepCertificateExpiry(ctx context.Context, now time.Time) (int, error) {
	if s.expiry.store == nil || s.expiry.owners == nil {
		return 0, nil
	}
	alerted := 0
	var after shared.ID
	for {
		recs, err := s.expiry.store.ListEnabledCertificates(ctx, after, samlCertSweepPage)
		if err != nil {
			return alerted, err
		}
		for _, rec := range recs {
			if s.sweepCertificate(ctx, rec, now) {
				alerted++
			}
		}
		if len(recs) < samlCertSweepPage {
			break
		}
		after = recs[len(recs)-1].TenantID
	}
	return alerted, nil
}

// samlCertSweepPage is how many organizations the sweep reads per page.
var samlCertSweepPage = 500

// sweepCertificate alerts one organization when its certificate reached a new
// notice level, and reports whether it did.
func (s *SAMLService) sweepCertificate(ctx context.Context, rec samldom.CertificateRecord, now time.Time) bool {
	cert, perr := parseCertificatePEM(rec.Certificate)
	if perr != nil {
		s.logger.Warn("saml certificate does not parse", "tenant_id", rec.TenantID.String())
		return false
	}
	level := samlCertNoticeFor(cert.NotAfter, now)
	if level < 0 || (rec.NoticeDays != nil && *rec.NoticeDays <= level) {
		return false
	}
	s.alertCertificateExpiry(ctx, rec.TenantID, cert, level, now)
	if err := s.expiry.store.SetCertificateNotice(ctx, rec.TenantID, level); err != nil {
		s.logger.Error("record saml certificate notice", "tenant_id", rec.TenantID.String(), "error", err)
		return false
	}
	return true
}

// unnamedOrganization stands in a notice when the name cannot be read.
const unnamedOrganization = "your organization"

func (s *SAMLService) alertCertificateExpiry(ctx context.Context, tenantID shared.ID, cert *x509.Certificate, level int, now time.Time) {
	owners, err := s.expiry.owners.ListActiveOwners(ctx, tenantID)
	if err != nil {
		s.logger.Error("list owners for saml certificate notice", "tenant_id", tenantID.String(), "error", err)
		return
	}
	orgName := unnamedOrganization
	if s.tenantRepo != nil {
		if t, terr := s.tenantRepo.GetByID(ctx, tenantID); terr == nil && t != nil {
			orgName = t.Name()
		}
	}
	date := notifymsg.Date(cert.NotAfter)
	var title, body string
	var msg *notificationdom.Message
	expiresAt := cert.NotAfter.UTC().Format(time.RFC3339)
	if !cert.NotAfter.After(now) {
		msg = notificationdom.Msg("saml.cert_expired", "org", orgName, "expires_at", expiresAt)
		title = "The SAML identity provider certificate has expired"
		body = fmt.Sprintf("The signing certificate of %s's SAML identity provider expired on %s. "+
			"SAML sign-in fails until the identity provider's current certificate is uploaded in the SAML settings.", orgName, date)
	} else {
		msg = notificationdom.Msg("saml.cert_expiring", "org", orgName, "expires_at", expiresAt, "days", max(level, 1))
		title = samlExpiringTitle(level)
		body = fmt.Sprintf("The signing certificate of %s's SAML identity provider expires on %s. "+
			"SAML sign-in stops working when it expires: ask the identity provider's administrator for the new certificate "+
			"and upload it in the SAML settings before then.", orgName, date)
	}
	s.expiry.tell(ctx, tenantID, owners, expiryNotice{msg: msg, title: title, body: body, resourceType: "saml_provider"}, s.logger)
}

// tell sends the notice to every owner. A delivery failure is logged: the
// next notice level comes anyway.
func (n ownerExpiryNotifier) tell(ctx context.Context, tenantID shared.ID, owners []ssochange.OwnerContact, notice expiryNotice, log *logger.Logger) {
	for _, o := range owners {
		uid := o.UserID
		if n.inApp != nil {
			if err := n.inApp.Notify(ctx, notificationdom.NotificationParams{
				TenantID:         tenantID,
				Audience:         notificationdom.AudienceUser,
				AudienceID:       &uid,
				NotificationType: notificationdom.TypeSystemAlert,
				Title:            notice.title,
				Body:             notice.body,
				Message:          notice.msg,
				Severity:         notificationdom.SeverityHigh,
				ResourceType:     notice.resourceType,
				URL:              weblink.SignInSingleSignOn,
			}); err != nil {
				log.Error("notify owner of an expiry", "resource", notice.resourceType, "tenant_id", tenantID.String(), "error", err)
			}
		}
		if n.mailer != nil && o.Email != "" {
			n.mailer.NotifySAMLCertificateExpiry(ctx, tenantID.String(), o.Email, o.Name, notice.title, notice.body)
		}
	}
}

func samlExpiringTitle(level int) string {
	return "The SAML identity provider certificate expires in " + notifymsg.Counted(max(level, 1), "day", "days")
}
