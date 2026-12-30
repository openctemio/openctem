package routes

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/app/suspension"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The routes of an organization's own sign-in settings: administrators read,
// owners act, and a suspended organization changes nothing.
func TestSSOSettings_Routes(t *testing.T) {
	h := newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		log := logger.NewNop()
		hs.OrganizationSSO = handler.NewOrganizationSSOHandler(ownersso.NewService(ownersso.Deps{
			Store: postgres.NewSSODisconnectRepository(db),
			Usage: postgres.NewConnectionUsageRepository(db),
			Setup: openSetup{},
			Locks: postgres.NewSSOLockRepository(db),
		}, log), log)
		hs.OrganizationGate = suspension.NewGate(postgres.NewOrganizationStatusRepository(db), nil, log)
	})
	t.Cleanup(func() { organizationAccessMiddleware, organizationGate = nil, nil })
	org := h.organization(1)
	base := "/api/v1/organization/settings/sso"
	connection := base + "/connections/" + uuid.NewString()

	do := func(method, path, role string) (int, string) {
		t.Helper()
		return h.send(method, path, map[string]string{"Authorization": "Bearer " + h.tenantToken(org, role)})
	}
	for _, tc := range []struct {
		name, method, path, role string
		want                     int
	}{
		{"an administrator reads", http.MethodGet, base, "admin", http.StatusOK},
		{"a member does not read", http.MethodGet, base, "member", http.StatusForbidden},
		{"an administrator does not see a removal", http.MethodGet, connection + "/removal", "admin", http.StatusForbidden},
		{"an administrator does not disconnect", http.MethodPost, connection + "/disconnect", "admin", http.StatusForbidden},
		{"an unknown connection", http.MethodGet, connection + "/removal", "owner", http.StatusNotFound},
	} {
		if got, body := do(tc.method, tc.path, tc.role); got != tc.want {
			t.Errorf("%s: status %d, want %d (%s)", tc.name, got, tc.want, body)
		}
	}

	h.exec(`UPDATE tenants SET status = 'suspended', suspended_at = now(), suspended_reason = 'test' WHERE id = $1`, org)
	if got, body := do(http.MethodPost, connection+"/disconnect", "owner"); got != http.StatusForbidden {
		t.Errorf("a suspended organization: status %d, want 403 (%s)", got, body)
	}
}

type openSetup struct{}

func (openSetup) RequireOwnerSetup(context.Context) error { return nil }
