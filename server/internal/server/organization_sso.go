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
func wireOrganizationSSO(h *routes.Handlers, db *postgres.DB, log *logger.Logger) {
	if db == nil {
		return
	}
	h.OrganizationSSO = handler.NewOrganizationSSOHandler(ownersso.NewService(ownersso.Deps{}, log), log)
}
