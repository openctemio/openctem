package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The upgrade adds scans:ci:runs:read to the catalog and to nobody: no role,
// built-in or custom, holds it until a person gives it. A custom role may.
func TestCIRunsReadPermission_NobodyGainsIt_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	var catalog, holders int
	if err := db.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM permissions WHERE id = 'scans:ci:runs:read' AND is_active),
			(SELECT count(*) FROM role_permissions rp JOIN roles r ON r.id = rp.role_id
			 WHERE rp.permission_id = 'scans:ci:runs:read' AND r.is_system)`).Scan(&catalog, &holders); err != nil {
		t.Fatal(err)
	}
	if catalog != 1 || holders != 0 {
		t.Fatalf("catalog rows %d (want 1), system roles holding it %d (want 0)", catalog, holders)
	}
	tenant := seedTestTenant(ctx, t, db)
	roleID := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO roles (id, tenant_id, slug, name, is_system)
		VALUES ($1, $2, $3, 'Developer', false)`, roleID.String(), tenant.String(), "dev-"+roleID.String()[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO role_permissions (id, role_id, permission_id) VALUES ($1, $2, 'scans:ci:runs:read')`,
		shared.NewID().String(), roleID.String()); err != nil {
		t.Fatalf("custom role refused scans:ci:runs:read: %v", err)
	}
}
