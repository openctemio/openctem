package postgres

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"regexp"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type restoreFixture struct {
	t    *testing.T
	db   *sql.DB
	repo *AssetRepository
}

func (x restoreFixture) exec(q string, args ...any) {
	x.t.Helper()
	if _, err := x.db.ExecContext(context.Background(), q, args...); err != nil {
		x.t.Fatalf("%s: %v", q, err)
	}
}

func (x restoreFixture) count(q string, args ...any) int {
	x.t.Helper()
	return countRows(context.Background(), x.t, x.db, q, args...)
}

func (x restoreFixture) edge(tenant, from, to shared.ID, kind string) {
	x.t.Helper()
	x.exec(`INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type, description, confidence, impact_weight, tags)
		VALUES ($1, $2, $3, $4, 'kept text', 'high', 9, '{a,b}')`, tenant.String(), from.String(), to.String(), kind)
}

// Deleting an asset and restoring it gives back what it was linked to, exactly
// as it was. Requires DATABASE_URL.
func TestAssetRestore_KeepsWhatItWasLinkedTo(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	x := restoreFixture{t, db, NewAssetRepository(&DB{DB: db})}
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	member, left := seedGroupsUser(ctx, t, db, "restore-member.test"), seedGroupsUser(ctx, t, db, "restore-left.test")
	addTenantMember(ctx, t, db, tenant, member)
	addTenantMember(ctx, t, db, tenant, left)

	victim := seedOwnedAsset(ctx, t, db, tenant, &member)
	app, child := seedOwnedAsset(ctx, t, db, tenant, nil), seedOwnedAsset(ctx, t, db, tenant, nil)
	group, gone := shared.NewID(), shared.NewID()
	x.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $3, 'kept group'), ($2, $3, 'group deleted meanwhile')`, group.String(), gone.String(), tenant.String())
	x.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $3), ($2, $3)`, group.String(), gone.String(), victim.String())
	x.exec(`UPDATE assets SET parent_id = $1 WHERE id = $2`, victim.String(), child.String())
	x.edge(tenant, app, victim, "runs_on")
	x.edge(tenant, victim, child, "contains")
	x.exec(`INSERT INTO asset_access_grants (tenant_id, asset_id, user_id, granted_by) VALUES ($1, $2, $3, $3), ($1, $2, $4, $3) ON CONFLICT DO NOTHING`,
		tenant.String(), victim.String(), member.String(), left.String())
	x.exec(`INSERT INTO asset_identifiers (tenant_id, asset_id, kind, value, strong) VALUES ($1, $2, 'ip', '10.99.0.1', false)`, tenant.String(), victim.String())
	x.exec(`INSERT INTO asset_services (tenant_id, asset_id, port, protocol, product) VALUES ($1, $2, 443, 'tcp', 'web')`, tenant.String(), victim.String())
	var name, edges string
	const edgeRows = `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.id), '[]')::text FROM asset_relationships r WHERE source_asset_id = $1 OR target_asset_id = $1`
	if err := db.QueryRowContext(ctx, `SELECT name FROM assets WHERE id = $1`, victim.String()).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, edgeRows, victim.String()).Scan(&edges); err != nil {
		t.Fatal(err)
	}

	if err := x.repo.Delete(ctx, tenant, victim, &member); err != nil {
		t.Fatal(err)
	}
	if n := x.count(`SELECT count(*) FROM asset_relationships WHERE source_asset_id = $1 OR target_asset_id = $1`, victim.String()); n != 0 {
		t.Fatalf("%d relationships of a deleted asset are still listed", n)
	}
	x.exec(`DELETE FROM asset_groups WHERE id = $1`, gone.String())
	x.exec(`UPDATE tenant_members SET status = 'suspended', suspended_at = now() WHERE tenant_id = $1 AND user_id = $2`, tenant.String(), left.String())

	// Another organization's asset, a live one and an unknown one: not found.
	for _, c := range []struct{ tenant, id shared.ID }{{other, victim}, {tenant, app}, {tenant, shared.NewID()}} {
		if _, err := x.repo.Restore(ctx, c.tenant, c.id); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("restore %v = %v, want not found", c, err)
		}
		if _, err := x.repo.DeletedAsset(ctx, c.tenant, c.id); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("deleted asset %v = %v, want not found", c, err)
		}
	}
	del, err := x.repo.DeletedAsset(ctx, tenant, victim)
	if err != nil || del.Name != name || del.DeletedBy == nil || *del.DeletedBy != member {
		t.Fatalf("deleted asset %+v (%v)", del, err)
	}

	res, err := x.repo.Restore(ctx, tenant, victim)
	if err != nil {
		t.Fatal(err)
	}
	// The group that is gone and the access of a person who is no longer
	// active do not come back, and the answer says so.
	if res.Name != name || res.LeftOut != 2 {
		t.Errorf("restore %+v, want the old name and two links left out", res)
	}
	var now string
	if err := db.QueryRowContext(ctx, edgeRows, victim.String()).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if now != edges {
		t.Errorf("relationships changed\nbefore %s\nafter  %s", edges, now)
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM assets WHERE id = $1 AND deleted_at IS NULL AND deleted_by IS NULL`: 1,
		`SELECT count(*) FROM asset_group_members WHERE asset_id = $1`:                            1,
		`SELECT count(*) FROM asset_owners WHERE asset_id = $1`:                                   1,
		`SELECT count(*) FROM asset_access_grants WHERE asset_id = $1`:                            1,
		`SELECT count(*) FROM user_accessible_assets WHERE asset_id = $1`:                         1,
		`SELECT count(*) FROM asset_identifiers WHERE asset_id = $1`:                              1,
		`SELECT count(*) FROM asset_services WHERE asset_id = $1 AND product = 'web'`:             1,
		`SELECT count(*) FROM assets WHERE parent_id = $1`:                                        1,
		`SELECT count(*) FROM asset_deleted_links WHERE asset_id = $1`:                            0,
	} {
		if n := x.count(q, victim.String()); n != want {
			t.Errorf("%s = %d, want %d", q, n, want)
		}
	}
	if _, err := x.repo.GetByName(ctx, tenant, name); err != nil {
		t.Errorf("by name after restore: %v", err)
	}
}

// Two linked assets deleted one after the other: the link comes back with the
// second restore, whichever order. Requires DATABASE_URL.
func TestAssetRestore_BothEndsDeleted(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	x := restoreFixture{t, db, NewAssetRepository(&DB{DB: db})}
	for _, firstBack := range []int{0, 1} {
		tenant := seedTestTenant(ctx, t, db)
		ends := []shared.ID{seedOwnedAsset(ctx, t, db, tenant, nil), seedOwnedAsset(ctx, t, db, tenant, nil)}
		x.edge(tenant, ends[0], ends[1], "runs_on")
		for _, id := range ends {
			if err := x.repo.Delete(ctx, tenant, id, nil); err != nil {
				t.Fatal(err)
			}
		}
		for i, id := range []shared.ID{ends[firstBack], ends[1-firstBack]} {
			res, err := x.repo.Restore(ctx, tenant, id)
			if err != nil || res.LeftOut != 0 {
				t.Fatalf("restore %d: %+v (%v)", i, res, err)
			}
			if n := x.count(`SELECT count(*) FROM asset_relationships WHERE tenant_id = $1`, tenant.String()); n != i {
				t.Errorf("first back %d: %d relationships after restore %d, want %d", firstBack, n, i+1, i)
			}
		}
	}
}

// A name that is in use again is a conflict and changes nothing; the kept
// links go with the asset when it is purged. Requires DATABASE_URL.
func TestAssetRestore_NameTakenAndPurge(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	x := restoreFixture{t, db, NewAssetRepository(&DB{DB: db})}
	tenant := seedTestTenant(ctx, t, db)
	id, far := seedOwnedAsset(ctx, t, db, tenant, nil), seedOwnedAsset(ctx, t, db, tenant, nil)
	x.edge(tenant, id, far, "runs_on")
	if err := x.repo.Delete(ctx, tenant, id, nil); err != nil {
		t.Fatal(err)
	}
	del, err := x.repo.DeletedAsset(ctx, tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	again, err := asset.NewAssetWithTenant(tenant, del.Name, asset.AssetTypeHost, asset.CriticalityLow)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.repo.Create(ctx, again); err != nil {
		t.Fatal(err)
	}
	if _, err := x.repo.Restore(ctx, tenant, id); !errors.Is(err, asset.ErrRestoreNameInUse) || !errors.Is(err, shared.ErrConflict) {
		t.Errorf("restore over a taken name = %v, want a conflict", err)
	}
	const kept = `SELECT count(*) FROM asset_deleted_links WHERE asset_id = $1`
	if n := x.count(kept, id.String()); n == 0 {
		t.Error("a refused restore lost the kept links")
	}
	x.exec(`DELETE FROM assets WHERE id = $1`, id.String()) // what the purge does
	if n := x.count(kept, id.String()); n != 0 {
		t.Errorf("%d kept links outlive the purged asset", n)
	}
}

// The neighbor of a deleted asset is merged into another one meanwhile: the
// restored asset is linked to the asset that was kept. Requires DATABASE_URL.
func TestAssetRestore_NeighbourMerged(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	x := restoreFixture{t, db, NewAssetRepository(&DB{DB: db})}
	tenant := seedTestTenant(ctx, t, db)
	victim, merged, keep := seedOwnedAsset(ctx, t, db, tenant, nil), seedOwnedAsset(ctx, t, db, tenant, nil), seedOwnedAsset(ctx, t, db, tenant, nil)
	x.edge(tenant, victim, merged, "contains")
	x.edge(tenant, merged, victim, "runs_on")
	x.exec(`UPDATE assets SET parent_id = $1 WHERE id = $2`, victim.String(), merged.String())
	if err := x.repo.Delete(ctx, tenant, victim, nil); err != nil {
		t.Fatal(err)
	}
	if err := mergeInTx(t, db, tenant, keep, merged); err != nil {
		t.Fatal(err)
	}
	res, err := x.repo.Restore(ctx, tenant, victim)
	if err != nil {
		t.Fatal(err)
	}
	if res.LeftOut != 0 {
		t.Errorf("%d links left out, want none", res.LeftOut)
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM asset_relationships WHERE source_asset_id = $1 AND target_asset_id = $2 AND relationship_type = 'contains'`: 1,
		`SELECT count(*) FROM asset_relationships WHERE source_asset_id = $2 AND target_asset_id = $1 AND relationship_type = 'runs_on'`:  1,
		`SELECT count(*) FROM assets WHERE parent_id = $1 AND id = $2`:                                                                    1,
	} {
		if n := x.count(q, victim.String(), keep.String()); n != want {
			t.Errorf("%s = %d, want %d", q, n, want)
		}
	}
}

type linkForeignKey struct {
	column, table string
	notNull       bool
}

func linkForeignKeys(t *testing.T, db *sql.DB, table string) (out []linkForeignKey) {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `
		SELECT DISTINCT a.attname, c.confrelid::regclass::text, a.attnotnull
		  FROM pg_constraint c
		  JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY(c.conkey)
		 WHERE c.contype = 'f' AND c.conrelid = $1::regclass
		 ORDER BY 1, 2`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k linkForeignKey
		if err := rows.Scan(&k.column, &k.table, &k.notNull); err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// uncheckedLinkColumns are the foreign key columns of the tables that a restore
// neither checks (still) nor empties (clear), and the clear entries that cannot
// work. The organization and the asset itself are there by definition.
func uncheckedLinkColumns(t *testing.T, db *sql.DB, tables []assetLinkTable) []string {
	t.Helper()
	var out []string
	for _, lt := range tables {
		found := map[string]bool{}
		for _, k := range linkForeignKeys(t, db, lt.name) {
			if k.column == "tenant_id" || (k.column == "asset_id" && k.table == "assets") {
				continue
			}
			found[k.column] = true
			want, cleared := lt.clear[k.column]
			switch {
			case cleared && (want != k.table || k.notNull):
				out = append(out, lt.name+"."+k.column+" cannot be emptied")
			case !cleared && !regexp.MustCompile(`\bx\.`+k.column+`\b`).MatchString(lt.still):
				out = append(out, lt.name+"."+k.column)
			}
		}
		for col := range lt.clear {
			if !found[col] {
				out = append(out, lt.name+"."+col+" is no foreign key")
			}
		}
	}
	return slices.Compact(out)
}

// One kept row that points at something that is gone fails the insert, and with
// it the whole restore. So every foreign key of every kept table is checked or
// emptied, also one that a later migration adds. Requires DATABASE_URL.
func TestAssetRestore_EveryForeignKeyIsChecked(t *testing.T) {
	db := openGroupsDB(t)
	if got := uncheckedLinkColumns(t, db, assetLinkTables); len(got) != 0 {
		t.Errorf("add these foreign keys to still or clear in assetLinkTables: %v", got)
	}
	// The check sees each entry that is taken out.
	for i, lt := range assetLinkTables {
		for col := range lt.clear {
			if regexp.MustCompile(`\bx\.` + col + `\b`).MatchString(lt.still) {
				continue
			}
			less := lt
			less.clear = maps.Clone(lt.clear)
			delete(less.clear, col)
			if got := uncheckedLinkColumns(t, db, []assetLinkTable{less}); !slices.Equal(got, []string{lt.name + "." + col}) {
				t.Errorf("without %s.%s the check reports %v", lt.name, col, got)
			}
		}
		if lt.still != sqlTrue {
			less := assetLinkTables[i]
			less.still = sqlTrue
			if got := uncheckedLinkColumns(t, db, []assetLinkTable{less}); len(got) == 0 {
				t.Errorf("without the condition of %s the check reports nothing", lt.name)
			}
		}
	}
}

// Erasing a person reaches what deleted assets are kept with, in every
// organization, and the assets can still be restored. Requires DATABASE_URL.
func TestAssetRestore_ErasedPerson(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	x := restoreFixture{t, db, NewAssetRepository(&DB{DB: db})}
	for name, erase := range map[string]func(tenant, user shared.ID) error{
		"by the organization": func(tenant, user shared.ID) error {
			x.exec(`UPDATE tenant_members SET status = 'offboarded', offboarded_at = now() WHERE tenant_id = $1 AND user_id = $2`, tenant.String(), user.String())
			return NewMemberLifecycleRepository(&DB{DB: db}).ErasePersonalData(ctx, tenant, user, "Erased user")
		},
		"own account": func(_, user shared.ID) error {
			x.exec(`INSERT INTO account_deletions (user_id, erase_after, claimed_at) VALUES ($1, now(), now())`, user.String())
			return NewAccountDeletionRepository(&DB{DB: db}).EraseAccount(ctx, user, "Erased user")
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := restoreFixture{t, db, x.repo}
			tenant := seedTestTenant(ctx, t, db)
			person, stays := seedGroupsUser(ctx, t, db, "restore-erased.test"), seedGroupsUser(ctx, t, db, "restore-stays.test")
			addTenantMember(ctx, t, db, tenant, person)
			addTenantMember(ctx, t, db, tenant, stays)
			owned, other, far := seedOwnedAsset(ctx, t, db, tenant, &person), seedOwnedAsset(ctx, t, db, tenant, &stays), seedOwnedAsset(ctx, t, db, tenant, nil)
			x.exec(`UPDATE asset_owners SET assigned_by = $1 WHERE asset_id = $2`, person.String(), other.String())
			x.exec(`INSERT INTO asset_access_grants (tenant_id, asset_id, user_id, granted_by) VALUES ($1, $2, $3, $4), ($1, $5, $4, $3)`,
				tenant.String(), other.String(), stays.String(), person.String(), owned.String())
			x.exec(`INSERT INTO relationship_suggestions (tenant_id, source_asset_id, target_asset_id, relationship_type, reason, status, reviewed_by, reviewed_at)
				VALUES ($1, $2, $3, 'runs_on', 'r', 'dismissed', $4, now())`, tenant.String(), other.String(), far.String(), person.String())
			for _, id := range []shared.ID{owned, other} {
				if err := x.repo.Delete(ctx, tenant, id, &stays); err != nil {
					t.Fatal(err)
				}
			}
			const named = `SELECT count(*) FROM asset_deleted_links WHERE tenant_id = $1 AND row_data::text LIKE '%' || $2 || '%'`
			if n := x.count(named, tenant.String(), person.String()); n != 5 {
				t.Fatalf("%d kept rows name the person before, want 5", n)
			}
			if err := erase(tenant, person); err != nil {
				t.Fatal(err)
			}
			if n := x.count(named, tenant.String(), person.String()); n != 0 {
				t.Errorf("%d kept rows still name the erased person", n)
			}
			if res, err := x.repo.Restore(ctx, tenant, other); err != nil || res.LeftOut != 0 {
				t.Errorf("restore after the erase: %+v (%v)", res, err)
			}
			for _, q := range []string{
				`SELECT count(*) FROM asset_owners WHERE asset_id = $1 AND user_id = $2 AND assigned_by IS NULL`,
				`SELECT count(*) FROM asset_access_grants WHERE asset_id = $1 AND user_id = $2 AND granted_by IS NULL`,
			} {
				if n := x.count(q, other.String(), stays.String()); n != 1 {
					t.Errorf("%s = %d, want 1", q, n)
				}
			}
		})
	}
}
