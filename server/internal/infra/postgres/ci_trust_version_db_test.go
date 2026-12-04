package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A trust configuration change applies only while the stored updated_at is
// the version it was read at: a stale write is ErrTrustConfigChanged and
// writes nothing; another tenant's id is not found (never "changed"); the
// version moves forward on every write. Requires DATABASE_URL.
func TestCITrustConfigVersionGuard(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewCIRunRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	c := &cirun.TrustConfig{ID: shared.NewID(), TenantID: tenant, Name: "gl", Provider: cirun.ProviderGitLab,
		Issuer: "https://gitlab.example.com", Audience: cirun.DefaultAudience(tenant), DefaultBranch: "main", Enabled: true,
		Rules: cirun.Rules{Owners: []string{"acme"}}, CreatedAt: time.Now().UTC()}
	if err := repo.CreateTrustConfig(ctx, c); err != nil {
		t.Fatal(err)
	}
	read, err := repo.GetTrustConfig(ctx, tenant, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !read.UpdatedAt.Equal(c.UpdatedAt) {
		t.Fatalf("created version %v, stored %v", c.UpdatedAt, read.UpdatedAt)
	}

	// Two writers read the same version; the first wins.
	a, b := *read, *read
	a.Rules.Owners = []string{"acme", "labs"}
	if err := repo.UpdateTrustConfig(ctx, &a); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if !a.UpdatedAt.After(read.UpdatedAt) {
		t.Fatalf("version did not move: %v -> %v", read.UpdatedAt, a.UpdatedAt)
	}
	b.Name = "renamed"
	if err := repo.UpdateTrustConfig(ctx, &b); !errors.Is(err, cirun.ErrTrustConfigChanged) || !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("stale write: %v, want ErrTrustConfigChanged", err)
	}
	now, _ := repo.GetTrustConfig(ctx, tenant, c.ID)
	if now.Name != "gl" || len(now.Rules.Owners) != 2 || !now.UpdatedAt.Equal(a.UpdatedAt) {
		t.Fatalf("stale write changed the row: %+v", now)
	}

	// Back-to-back writes still move the version.
	next := *now
	if err := repo.UpdateTrustConfig(ctx, &next); err != nil {
		t.Fatal(err)
	}
	again := next
	if err := repo.UpdateTrustConfig(ctx, &again); err != nil || !again.UpdatedAt.After(next.UpdatedAt) {
		t.Fatalf("back-to-back write: %v %v -> %v", err, next.UpdatedAt, again.UpdatedAt)
	}

	// Another tenant: not found, even with the current version.
	foreign := again
	foreign.TenantID = other
	if err := repo.UpdateTrustConfig(ctx, &foreign); !errors.Is(err, shared.ErrNotFound) || errors.Is(err, cirun.ErrTrustConfigChanged) {
		t.Fatalf("cross-tenant write: %v, want not found", err)
	}
	gone := again
	gone.ID = shared.NewID()
	if err := repo.UpdateTrustConfig(ctx, &gone); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("unknown id: %v", err)
	}
}
