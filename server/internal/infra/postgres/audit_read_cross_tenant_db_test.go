package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The audit log pages (GET /audit-logs, /stats, /{id}, /resource/{type}/{id}
// and /user/{id}) pass the caller's tenant from the token to these reads.
// Tenant B asking for tenant A's row id, resource or actor gets nothing: the
// id answers not found (the handler's 404, no existence oracle) and the lists
// and counts are empty. Requires DATABASE_URL.
func TestAuditRepository_ReadsNeverCrossTheTenant(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	repo := NewAuditRepository(&DB{DB: sqlDB})
	a := seedTestTenant(ctx, t, sqlDB)
	b := seedTestTenant(ctx, t, sqlDB)
	actor := seedGroupsUser(ctx, t, sqlDB, "audit-xt.example.com")

	rowID := shared.NewID()
	resourceID := shared.NewID().String()
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO audit_logs (id, tenant_id, actor_id, actor_email, action, resource_type, resource_id, resource_name, result, severity, message, logged_at)
		VALUES ($1, $2, $3, 'x@example.com', 'settings.updated', 'settings', $4, 'a-secret', 'success', 'low', 'm', $5)`,
		rowID.String(), a.String(), actor.String(), resourceID, time.Now().UTC()); err != nil {
		t.Fatalf("insert: %v", err)
	}
	t.Cleanup(func() {
		_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM audit_logs WHERE id = $1`, rowID.String())
	})
	page := pagination.New(1, 50)

	// Tenant A reads its own row through every path (the reads work).
	if _, err := repo.GetByTenantAndID(ctx, a, rowID); err != nil {
		t.Fatalf("own get: %v", err)
	}
	if res, err := repo.ListByResource(ctx, a, auditdom.ResourceType("settings"), resourceID, page); err != nil || res.Total != 1 {
		t.Fatalf("own resource history: total %d, %v", res.Total, err)
	}
	if res, err := repo.ListByActor(ctx, a, actor, page); err != nil || res.Total != 1 {
		t.Fatalf("own actor activity: total %d, %v", res.Total, err)
	}

	// Tenant B: not found by id, empty lists, zero counts.
	if _, err := repo.GetByTenantAndID(ctx, b, rowID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("get from another tenant: want not found, got %v", err)
	}
	if res, err := repo.ListByResource(ctx, b, auditdom.ResourceType("settings"), resourceID, page); err != nil || res.Total != 0 || len(res.Data) != 0 {
		t.Fatalf("resource history from another tenant: total %d rows %d, %v", res.Total, len(res.Data), err)
	}
	if res, err := repo.ListByActor(ctx, b, actor, page); err != nil || res.Total != 0 || len(res.Data) != 0 {
		t.Fatalf("actor activity from another tenant: total %d rows %d, %v", res.Total, len(res.Data), err)
	}
	filter := auditdom.NewFilter().WithTenantID(b).WithResourceID(resourceID).WithActorID(actor)
	if res, err := repo.List(ctx, filter, page); err != nil || res.Total != 0 || len(res.Data) != 0 {
		t.Fatalf("filtered list from another tenant: total %d rows %d, %v", res.Total, len(res.Data), err)
	}
	if n, err := repo.Count(ctx, filter); err != nil || n != 0 {
		t.Fatalf("count (stats) from another tenant: %d, %v", n, err)
	}
	if res, err := repo.List(ctx, auditdom.NewFilter().WithTenantID(b).WithSearchTerm("a-secret"), page); err != nil || res.Total != 0 {
		t.Fatalf("search from another tenant: total %d, %v", res.Total, err)
	}
}
