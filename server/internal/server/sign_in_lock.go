package server

import (
	"context"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/signinlock"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/http/routes"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// scimLocks reads the sign-in lock for directory provisioning; nil without a database.
func scimLocks(db *postgres.DB) middleware.SCIMLocks {
	if db == nil {
		return nil
	}
	return postgres.NewSSOLockRepository(db)
}

// wireSignInLock serves turning a sign-in connection off at once and unlocking
// (docs/specs/organization-sign-in-emergency-off.md), and shows the lock to the
// owners with the changes that wait for them and on the directory sync page.
func wireSignInLock(h *routes.Handlers, repos *Repositories, svc *Services, db *postgres.DB, log *logger.Logger) {
	if db == nil {
		return
	}
	locks := postgres.NewSSOLockRepository(db)
	if h.SSOChange != nil {
		h.SSOChange.SetLocks(locks)
	}
	if h.SCIMToken != nil {
		h.SCIMToken.SetLocks(locks)
	}
	if repos.Admin == nil {
		return
	}
	d := signinlock.Deps{Store: locks, Usage: postgres.NewConnectionUsageRepository(db)}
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
	if repos.AdminAuditLog != nil {
		d.PlatformLog = repos.AdminAuditLog
	}
	if svc.Audit != nil {
		d.OrganizationLog = svc.Audit
	}
	if svc.OAuth != nil {
		d.SocialSignIns = func() (google, microsoft, github bool) {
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
	if svc.Tenant != nil {
		d.StopRequiring = func(ctx context.Context, tenantID shared.ID, actx auditapp.AuditContext) error {
			off := false
			_, _, err := svc.Tenant.SaveSecuritySettings(ctx, tenantID.String(), tenantapp.UpdateSecuritySettingsInput{SSOEnforced: &off}, actx)
			return err
		}
	}
	h.AdminSignInLock = handler.NewAdminSignInLockHandler(signinlock.NewService(d, log), repos.Admin, log)
}
