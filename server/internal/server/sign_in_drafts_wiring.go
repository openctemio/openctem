package server

import (
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// wireSignInDrafts connects the setups an organization prepares to the test
// sign-in and to the sweep of stale ones
// (docs/specs/organization-sign-in-own-provider.md).
func wireSignInDrafts(svc *Services, db *postgres.DB, log *logger.Logger) {
	if db == nil || svc.SSO == nil || svc.Audit == nil {
		return
	}
	d := ownersso.Deps{
		Drafts:          postgres.NewSSODraftRepository(db),
		TurnOns:         postgres.NewSSOTurnOnRepository(db),
		OrganizationLog: svc.Audit,
	}
	if svc.SSOChange != nil {
		d.Notices = svc.SSOChange
	}
	drafts := ownersso.NewService(d, log)
	svc.SSO.SetDraftTests(drafts)
	svc.SignInDrafts = drafts
}
