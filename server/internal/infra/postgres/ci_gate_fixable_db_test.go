package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// fixable_only round-trips on a policy. What counts as a known fix is tested
// through the real ingest (tests/integration, TestCIGateFixableOnly_*).
func TestCIGateFixableOnly(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewCIRunRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	now := time.Now().UTC()

	p := &cirun.GatePolicy{ID: shared.NewID(), TenantID: tenant, ScopeType: cirun.ScopeTenant, Enabled: true,
		Mode: cirun.ModeEnforce, FailOnSeverity: "high", FixableOnly: true, AllowRepoPolicy: true, CreatedAt: now}
	if err := repo.CreateGatePolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetGatePolicy(ctx, tenant, p.ID)
	if err != nil || !got.FixableOnly {
		t.Fatalf("created: %+v %v", got, err)
	}
	got.FixableOnly = false
	if err := repo.UpdateGatePolicy(ctx, got); err != nil {
		t.Fatal(err)
	}
	if again, _ := repo.GetGatePolicy(ctx, tenant, p.ID); again.FixableOnly {
		t.Fatal("update did not store fixable_only")
	}
}
