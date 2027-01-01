package server

import (
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/routes"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// wireOrganizationSSO serves an organization's own sign-in settings
// (docs/specs/organization-sign-in-own-provider.md).
func wireOrganizationSSO(h *routes.Handlers, svc *Services, db *postgres.DB, log *logger.Logger) {
	if db == nil || svc.Auth == nil || svc.OrganizationSetup == nil {
		return
	}
	d := ownersso.Deps{
		Store:  postgres.NewSSODisconnectRepository(db),
		Usage:  postgres.NewConnectionUsageRepository(db),
		Locks:  postgres.NewSSOLockRepository(db),
		Proofs: svc.Auth,
		Setup:  svc.OrganizationSetup,
	}
	// Only what exists: a nil pointer in an interface would not be nil.
	if svc.Session != nil {
		d.Sessions = svc.Session
	}
	if svc.WebSocketHub != nil {
		d.Sockets = svc.WebSocketHub
	}
	if svc.SSOChange != nil {
		d.Owners = svc.SSOChange
	}
	if svc.Audit != nil {
		d.OrganizationLog = svc.Audit
	}
	if svc.OAuth != nil {
		d.SocialSignIns = socialSignIns(svc)
	}
	h.OrganizationSSO = handler.NewOrganizationSSOHandler(ownersso.NewService(d, log), log)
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
