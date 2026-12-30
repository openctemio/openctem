package postgres

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/businessservice"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// seedBusinessService stores a service of the tenant and returns its id.
func seedBusinessService(ctx context.Context, t *testing.T, db *sql.DB, tenant shared.ID, name string) shared.ID {
	t.Helper()
	id := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO business_services (id, tenant_id, name, criticality) VALUES ($1, $2, $3, 'low')`,
		id.String(), tenant.String(), name); err != nil {
		t.Fatalf("seed service: %v", err)
	}
	return id
}

// seedBusinessServiceAsset stores a live asset of the tenant and returns its id.
func seedBusinessServiceAsset(ctx context.Context, t *testing.T, db *sql.DB, tenant shared.ID) shared.ID {
	t.Helper()
	id := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`,
		id.String(), tenant.String(), "a-"+id.String()); err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	return id
}

// One business service lists at most the cap of asset links, only its own
// tenant's, newest first.
func TestBusinessServiceRepository_ListAssetsCapped(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewBusinessServiceRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	svc := seedBusinessService(ctx, t, db, tenant, "svc")
	for i := 0; i < 5; i++ {
		if err := repo.LinkAsset(ctx, tenant, svc, seedBusinessServiceAsset(ctx, t, db, tenant), ""); err != nil {
			t.Fatalf("link: %v", err)
		}
	}
	got, err := repo.ListAssets(ctx, tenant, svc, 3)
	if err != nil || len(got) != 3 {
		t.Fatalf("listed %d links (err %v), want the cap of 3", len(got), err)
	}
	for _, l := range got {
		if l.DependencyType != "runs_on" {
			t.Fatalf("an empty dependency type stored %q, want runs_on", l.DependencyType)
		}
	}
	// Another tenant's id as the scope yields nothing.
	if other, err := repo.ListAssets(ctx, shared.NewID(), svc, 3); err != nil || len(other) != 0 {
		t.Fatalf("foreign tenant read %d links (err %v)", len(other), err)
	}
}

// The list total and the visibility checks run for every scope the reader
// can have. An administrator from whom private program assets are hidden
// gets an Unrestricted scope (not nil): its predicate is TRUE and the
// statement takes no scope argument. Passing the asset_count arguments
// anyway made the list a server error ("got 3 parameters but the statement
// requires 1") in every organization with a private program, and the write
// and asset-list checks answered 404 for every service.
func TestBusinessServiceRepository_VisibilityEveryScope(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewBusinessServiceRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	linked := seedBusinessService(ctx, t, db, tenant, "linked")
	empty := seedBusinessService(ctx, t, db, tenant, "empty")
	foreign := seedBusinessService(ctx, t, db, other, "foreign")
	if err := repo.LinkAsset(ctx, tenant, linked, seedBusinessServiceAsset(ctx, t, db, tenant), ""); err != nil {
		t.Fatal(err)
	}

	user := shared.NewID()
	cases := []struct {
		name  string
		scope *shared.DataScope
		total int64
		// what the reader sees, and what they may write (a service with no
		// linked asset stays writable to a restricted reader).
		seesLinked, writesEmpty bool
	}{
		{"no scope (owner)", nil, 2, true, true},
		{"unrestricted with hidden program assets", &shared.DataScope{TenantID: tenant, UserID: user, Unrestricted: true}, 2, true, true},
		{"restricted, no scope rows", &shared.DataScope{TenantID: tenant, UserID: user}, 0, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			items, total, err := repo.List(ctx, tenant, c.scope, 20, 0)
			if err != nil || total != c.total || int64(len(items)) != c.total {
				t.Fatalf("total = %d, %d items (err %v), want %d", total, len(items), err, c.total)
			}
			ok, err := repo.VisibleExists(ctx, tenant, linked, c.scope, false)
			if err != nil || ok != c.seesLinked {
				t.Fatalf("sees linked = %v (err %v), want %v", ok, err, c.seesLinked)
			}
			ok, err = repo.VisibleExists(ctx, tenant, empty, c.scope, true)
			if err != nil || ok != c.writesEmpty {
				t.Fatalf("writes empty = %v (err %v), want %v", ok, err, c.writesEmpty)
			}
			// Another tenant's service is never visible nor writable, and
			// it never counts.
			for _, orUnlinked := range []bool{false, true} {
				if ok, err := repo.VisibleExists(ctx, tenant, foreign, c.scope, orUnlinked); err != nil || ok {
					t.Fatalf("foreign service visible=%v (err %v, orUnlinked %v)", ok, err, orUnlinked)
				}
			}
			if _, err := repo.Get(ctx, tenant, linked, c.scope); c.seesLinked != (err == nil) {
				t.Fatalf("get linked: err %v, want visible %v", err, c.seesLinked)
			}
		})
	}
	if _, total, err := repo.List(ctx, shared.NewID(), nil, 20, 0); err != nil || total != 0 {
		t.Fatalf("unknown tenant counted %d (err %v)", total, err)
	}
}

// Another tenant reaches none of a service's rows through the repository,
// even when it skips the handler's checks and names its own asset: the
// service is read on the caller's tenant in the same statement as the link
// write, so no link is stored under another tenant's service.
func TestBusinessServiceRepository_OtherTenantReachesNothing(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewBusinessServiceRepository(&DB{DB: db})
	owner := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	svc := seedBusinessService(ctx, t, db, owner, "owned")
	ownAsset := seedBusinessServiceAsset(ctx, t, db, owner)
	otherAsset := seedBusinessServiceAsset(ctx, t, db, other)
	if err := repo.LinkAsset(ctx, owner, svc, ownAsset, "depends_on"); err != nil {
		t.Fatal(err)
	}
	links := func() int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM business_service_assets WHERE service_id = $1`, svc.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if err := repo.LinkAsset(ctx, other, svc, otherAsset, ""); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("link under another tenant's service = %v, want not found", err)
	}
	if err := repo.LinkAsset(ctx, owner, svc, otherAsset, ""); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("link of another tenant's asset = %v, want not found", err)
	}
	if err := repo.UnlinkAsset(ctx, other, svc, ownAsset); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("unlink by another tenant = %v, want not found", err)
	}
	if n := links(); n != 1 {
		t.Fatalf("links after another tenant's calls = %d, want 1", n)
	}
	if got, err := repo.ListAssets(ctx, other, svc, 10); err != nil || len(got) != 0 {
		t.Errorf("another tenant listed %d links (err %v)", len(got), err)
	}
	if got, err := repo.LinkedAssetIDs(ctx, other, svc); err != nil || len(got) != 0 {
		t.Errorf("another tenant read %d linked ids (err %v)", len(got), err)
	}
	if _, err := repo.Get(ctx, other, svc, nil); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("get by another tenant = %v, want not found", err)
	}
	if ok, err := repo.VisibleExists(ctx, other, svc, nil, true); err != nil || ok {
		t.Errorf("visible to another tenant = %v (err %v)", ok, err)
	}
	if _, err := repo.Update(ctx, other, svc, businessservice.UpdateInput{
		Input: businessservice.Input{Name: "taken over", Criticality: "critical"}, ExpectCriticality: "low",
	}, nil); !errors.Is(err, businessservice.ErrChanged) {
		t.Errorf("update by another tenant = %v, want no row changed", err)
	}
	if _, err := repo.Delete(ctx, other, svc); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("delete by another tenant = %v, want not found", err)
	}
	if ok, err := repo.AssetExists(ctx, other, ownAsset); err != nil || ok {
		t.Errorf("another tenant's asset exists = %v (err %v)", ok, err)
	}

	rec, err := repo.Get(ctx, owner, svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Name != "owned" || rec.Criticality != "low" || rec.AssetCount != 1 {
		t.Fatalf("service after another tenant's calls = %+v", rec)
	}

	// The owner's own calls still work: a repeated link changes nothing,
	// an unlink removes it once.
	if err := repo.LinkAsset(ctx, owner, svc, ownAsset, "depends_on"); err != nil {
		t.Fatalf("repeated link: %v", err)
	}
	if err := repo.UnlinkAsset(ctx, owner, svc, ownAsset); err != nil {
		t.Fatalf("unlink: %v", err)
	}
	if err := repo.UnlinkAsset(ctx, owner, svc, ownAsset); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("second unlink = %v, want not found", err)
	}
}
