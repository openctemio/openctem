package server

import (
	"net/url"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/routes"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// wireOrganizationSSO serves an organization's own sign-in settings
// (docs/specs/organization-sign-in-own-provider.md).
func wireOrganizationSSO(h *routes.Handlers, svc *Services, db *postgres.DB, publicURL string, secureCookies bool, log *logger.Logger) {
	if db == nil || svc.Auth == nil || svc.OrganizationSetup == nil {
		return
	}
	d := ownersso.Deps{
		Store:   postgres.NewSSODisconnectRepository(db),
		Drafts:  postgres.NewSSODraftRepository(db),
		TurnOns: postgres.NewSSOTurnOnRepository(db),
		AppURL:  originOf(publicURL),
		Usage:   postgres.NewConnectionUsageRepository(db),
		Locks:   postgres.NewSSOLockRepository(db),
		Proofs:  svc.Auth,
		Setup:   svc.OrganizationSetup,
	}
	// Only what exists: a nil pointer in an interface would not be nil.
	if svc.SSO != nil {
		d.Tester, d.Admissions = svc.SSO, svc.SSO
	}
	if svc.Encryptor != nil {
		d.Sealer = svc.Encryptor
	}
	if svc.Session != nil {
		d.Sessions = svc.Session
	}
	if svc.WebSocketHub != nil {
		d.Sockets = svc.WebSocketHub
	}
	if svc.SSOChange != nil {
		d.Owners, d.Notices = svc.SSOChange, svc.SSOChange
	}
	if svc.Audit != nil {
		d.OrganizationLog = svc.Audit
	}
	if svc.OAuth != nil {
		d.SocialSignIns = socialSignIns(svc)
	}
	h.OrganizationSSO = handler.NewOrganizationSSOHandler(ownersso.NewService(d, log), log)
	h.OrganizationSSO.SetSecureCookies(secureCookies)
}

// originOf keeps the scheme and host of the app's public address, the only
// parts a return address is built from. Anything else answers "".
func originOf(publicURL string) string {
	u, err := url.Parse(strings.TrimSpace(publicURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// socialSignIns answers which social sign-ins this installation offers.
func socialSignIns(svc *Services) func() (google, microsoft, github bool) {
	return func() (google, microsoft, github bool) {
		for _, p := range svc.OAuth.GetAvailableProviders() {
			switch p.ID {
			case "google":
				google = p.Enabled
			case "microsoft":
				microsoft = p.Enabled
			case "github":
				github = p.Enabled
			}
		}
		return google, microsoft, github
	}
}
