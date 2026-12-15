package integration

// Creating a first organization that requires two-factor authentication from
// its owner (here through the platform floor for administrators): the
// organization and its starting set exist, no organization token is minted,
// and the session stays signed in so the owner sets the factor up in place
// instead of typing the password again on a blank sign-in form.
//
// Requires DATABASE_URL pointing at a fully migrated database.

import (
	"context"
	"testing"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/platformmfa"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type adminsFloor struct{}

func (adminsFloor) Policy(context.Context) (platformmfa.Policy, error) {
	return platformmfa.Policy{Floor: tenantdom.MFAFloorAdmins}, nil
}

func TestCreateFirstTeamNeedingTwoFactorKeepsTheSession(t *testing.T) {
	db := openConsoleDB(t)
	ctx := context.Background()

	svc := orgAuthService(db, config.SignupModeOpen)
	cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	svc.SetMFA(postgres.NewUserMFARepository(db), cipher, "OpenCTEM")
	svc.SetMFAFloor(adminsFloor{}, nil)
	type applied struct{ tenant, preset string }
	var presets []applied
	svc.SetModulePresetApplier(func(_ context.Context, tenantID, presetID string, _ auditapp.AuditContext) error {
		presets = append(presets, applied{tenantID, presetID})
		return nil
	})

	_, refresh := orgSelfServiceUser(t, db, svc)
	slug := "mfa1st-" + uuid.NewString()[:8]
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE slug = $1`, slug) })

	res, err := svc.CreateFirstTeam(ctx, authapp.CreateFirstTeamInput{
		RefreshToken: refresh, TeamName: "Two Factor Team", TeamSlug: slug, ModulePresetID: "minimal",
	})
	if err != nil {
		t.Fatalf("the organization is created even when its owner still needs 2FA: %v", err)
	}
	if !res.MFARequired || res.AccessToken != "" {
		t.Fatalf("no organization token before the second factor: %+v", res)
	}
	if res.RefreshToken == "" || res.RefreshToken == refresh || res.Tenant.TenantSlug != slug {
		t.Fatalf("a rotated refresh token keeps the session: %+v", res)
	}
	if len(presets) != 1 || presets[0].tenant != res.Tenant.TenantID || presets[0].preset != "minimal" {
		t.Fatalf("the starting set is applied to the new organization: %+v", presets)
	}

	// The same session continues into the second-factor setup in place.
	info, err := svc.SessionMFAChallenge(ctx, res.RefreshToken, "198.51.100.7", "test")
	if err != nil {
		t.Fatalf("the kept session asks for the enrollment challenge: %v", err)
	}
	if info.Purpose != mfa.PurposeEnroll {
		t.Fatalf("an owner without 2FA enrolls, got %q", info.Purpose)
	}

	// The spent token stays spent (rotation, not a second live token).
	if _, err := svc.SessionMFAChallenge(ctx, refresh, "198.51.100.7", "test"); err == nil {
		t.Fatal("the refresh token used to create the organization must not work again")
	}
}
