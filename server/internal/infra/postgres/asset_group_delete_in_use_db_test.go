package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Deleting an asset group that scans use is refused: scans.asset_group_id
// cascades, so the delete used to take the scans (their schedules and
// approval history) with it, and scans that listed the group among their
// groups kept an id of a group that no longer exists. A group no scan uses
// is deleted; another tenant's scans never hold a group; another tenant's
// id still answers not found.
func TestAssetGroupDelete_RefusedWhileScansUseIt_DB(t *testing.T) {
	db, ctx := openRegistryDB(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q[:40], err)
		}
	}
	newTenant := func() shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'group in use', $2)`, id.String(), "giu-"+id.String())
		t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String()) })
		return id
	}
	newGroup := func(tenant shared.ID, name string) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, $3)`, id.String(), tenant.String(), name)
		return id
	}
	scanCount := func(tenant shared.ID) int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM scans WHERE tenant_id = $1`, tenant.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	tenant, other := newTenant(), newTenant()
	primary := newGroup(tenant, "primary")
	listed := newGroup(tenant, "listed")
	unused := newGroup(tenant, "unused")
	exec(`INSERT INTO scans (id, tenant_id, name, asset_group_id, scan_type, scanner_name) VALUES ($1, $2, 'daily', $3, 'single', 'nuclei')`,
		shared.NewID().String(), tenant.String(), primary.String())
	exec(`INSERT INTO scans (id, tenant_id, name, asset_group_ids, scan_type, scanner_name) VALUES ($1, $2, 'weekly', ARRAY[$3]::uuid[], 'single', 'nuclei')`,
		shared.NewID().String(), tenant.String(), listed.String())

	repo := NewAssetGroupRepository(&DB{DB: db})

	for name, g := range map[string]shared.ID{"primary group": primary, "listed group": listed} {
		err := repo.Delete(ctx, tenant, g)
		if !errors.Is(err, assetgroup.ErrGroupInUse) || !errors.Is(err, shared.ErrConflict) {
			t.Fatalf("%s: delete = %v, want ErrGroupInUse (a conflict)", name, err)
		}
	}
	if n := scanCount(tenant); n != 2 {
		t.Fatalf("scans after the refused deletes = %d, want 2", n)
	}

	// Another tenant's id is not found, whether or not the group is in use.
	if err := repo.Delete(ctx, other, primary); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant delete = %v, want not found", err)
	}
	if err := repo.Delete(ctx, other, unused); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant delete of an unused group = %v, want not found", err)
	}

	// A group no scan uses is deleted, and a missing one is not found.
	if err := repo.Delete(ctx, tenant, unused); err != nil {
		t.Fatalf("delete of an unused group: %v", err)
	}
	if err := repo.Delete(ctx, tenant, unused); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("second delete = %v, want not found", err)
	}

	// Once the scan no longer uses it, the group is deleted.
	exec(`UPDATE scans SET asset_group_ids = '{}', targets = ARRAY['example.com'] WHERE tenant_id = $1 AND name = 'weekly'`, tenant.String())
	if err := repo.Delete(ctx, tenant, listed); err != nil {
		t.Fatalf("delete after the scan dropped the group: %v", err)
	}
}
