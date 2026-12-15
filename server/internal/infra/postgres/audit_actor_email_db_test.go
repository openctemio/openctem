package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A row written with only an actor id still names the person when it is read:
// the reader falls back to the user's address instead of showing "System".
// Requires DATABASE_URL.
func TestAuditRepository_ReadNamesActorWhoseRowHasOnlyAnID(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	repo := NewAuditRepository(&DB{DB: sqlDB})
	tenant := seedTestTenant(ctx, t, sqlDB)
	user := seedGroupsUser(ctx, t, sqlDB, "audit-actor.example.com")

	var wantEmail string
	if err := sqlDB.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, user.String()).Scan(&wantEmail); err != nil {
		t.Fatal(err)
	}
	rowID := shared.NewID()
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO audit_logs (id, tenant_id, actor_id, action, resource_type, resource_id, result, severity, message, logged_at)
		VALUES ($1, $2, $3, 'pentest.campaign.member_role_changed', 'campaign', 'c', 'success', 'low', 'm', $4)`,
		rowID.String(), tenant.String(), user.String(), time.Now().UTC()); err != nil {
		t.Fatalf("insert: %v", err)
	}
	// A row with no actor id at all stays anonymous (a real system event).
	sysID := shared.NewID()
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO audit_logs (id, tenant_id, action, resource_type, resource_id, result, severity, message, logged_at)
		VALUES ($1, $2, 'settings.updated', 'settings', 'r', 'success', 'low', 'm', $3)`,
		sysID.String(), tenant.String(), time.Now().UTC()); err != nil {
		t.Fatalf("insert: %v", err)
	}

	got, err := repo.GetByTenantAndID(ctx, tenant, rowID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActorEmail() != wantEmail {
		t.Fatalf("actor email = %q, want %q", got.ActorEmail(), wantEmail)
	}
	sys, err := repo.GetByTenantAndID(ctx, tenant, sysID)
	if err != nil {
		t.Fatal(err)
	}
	if sys.ActorEmail() != "" {
		t.Fatalf("system row actor = %q, want empty", sys.ActorEmail())
	}
}
