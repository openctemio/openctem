package unit

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/audit"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// failingSSOStore fails the first n attempts to end credentials.
type failingSSOStore struct {
	*fakeSSOStore
	fail, calls int
}

func (f *failingSSOStore) RevokeCredentials(ctx context.Context, tenantID, actorID shared.ID) (int, int, error) {
	f.calls++
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	if f.calls <= f.fail {
		return 0, 0, errors.New("busy")
	}
	return f.fakeSSOStore.RevokeCredentials(ctx, tenantID, actorID)
}

// Turning Require SSO on ends the existing keys and connections even when the
// first attempt fails, says how many ended, and says so when it could not.
func TestEnforceSSO_ReportsWhatEnded(t *testing.T) {
	run := func(t *testing.T, fail int) (*tenantapp.TenantService, *failingSSOStore, shared.ID, *tenantapp.AccessEnded) {
		t.Helper()
		svc, repo := newTestTenantService()
		svc.SetSSOPathChecker(&mockSSOPathChecker{usable: true})
		tn := seedTenant(repo, "Team", "ends")
		svc.SetSSODomainChecker(fixedSSODomain{ok: true, only: tn.ID()})
		store := &failingSSOStore{fakeSSOStore: readySSOStore(), fail: fail}
		svc.SetSSOEnforcementStore(store)
		_, ended, err := svc.SaveSecuritySettings(context.Background(), tn.ID().String(),
			tenantapp.UpdateSecuritySettingsInput{SSOEnforced: boolPtr(true)}, audit.AuditContext{})
		if err != nil {
			t.Fatal(err)
		}
		return svc, store, tn.ID(), ended
	}
	t.Run("tries again", func(t *testing.T) {
		_, store, _, ended := run(t, 1)
		if !store.revoked || ended == nil || ended.Failed || ended.APIKeys != 2 || ended.Connections != 1 {
			t.Fatalf("revoked %v, reported %+v; want 2 keys and 1 connection", store.revoked, ended)
		}
	})
	t.Run("a failure is reported, and can be asked for again", func(t *testing.T) {
		svc, store, id, ended := run(t, 1000)
		if ended == nil || !ended.Failed {
			t.Fatalf("reported %+v, want failed", ended)
		}
		store.fail = 0
		_, ended, err := svc.SaveSecuritySettings(context.Background(), id.String(),
			tenantapp.UpdateSecuritySettingsInput{SSOEnforced: boolPtr(true), RevokeCredentialsOnSSOEnforce: boolPtr(true)}, audit.AuditContext{})
		if err != nil || !store.revoked || ended == nil || ended.APIKeys != 2 {
			t.Fatalf("asked again: revoked %v, %+v, %v", store.revoked, ended, err)
		}
	})
}
