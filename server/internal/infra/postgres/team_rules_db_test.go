package postgres

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Changing a tag evaluates an asset without its asset groups. A team that has
// the asset through one keeps it, and its members keep their access; once the
// asset left the group, the same evaluation takes both away. An asset group of
// another tenant is never read.
func TestEvaluateAsset_AssetGroupTeams_DB(t *testing.T) {
	f := newRuleFixture(t)
	other := seedTestTenant(f.ctx, t, f.db)
	member := seedGroupsUser(f.ctx, t, f.db, "team-rules-"+shared.NewID().String()+".test")
	repo := NewAccessControlRepository(&DB{DB: f.db})
	svc := scope.NewRuleService(repo, nil, logger.NewNop())
	svc.SetAssetGroupReader(repo)

	asset, team := shared.NewID(), shared.NewID()
	f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'domain')`, asset.String(), f.tenant.String(), asset.String()+".example.com")
	f.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, f.group.String(), asset.String())
	f.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member') ON CONFLICT DO NOTHING`, member.String(), f.tenant.String())
	f.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Team', $3)`, team.String(), f.tenant.String(), "t-"+team.String())
	f.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, team.String(), member.String())
	f.exec(`INSERT INTO group_asset_scope_rules (tenant_id, group_id, name, rule_type, match_asset_group_ids) VALUES ($1, $2, 'r', 'asset_group_match', ARRAY[$3]::uuid[])`,
		f.tenant.String(), team.String(), f.group.String())

	has := func(when string, want bool) {
		t.Helper()
		var owned, seen bool
		if err := f.db.QueryRowContext(f.ctx, `SELECT EXISTS (SELECT 1 FROM asset_owners WHERE asset_id = $1 AND group_id = $2),
			EXISTS (SELECT 1 FROM user_accessible_assets WHERE asset_id = $1 AND user_id = $3)`,
			asset.String(), team.String(), member.String()).Scan(&owned, &seen); err != nil {
			t.Fatal(err)
		}
		if owned != want || seen != want {
			t.Fatalf("%s: team has it %v, member sees it %v, want %v", when, owned, seen, want)
		}
	}
	if _, err := svc.ReconcileGroup(f.ctx, f.tenant.String(), team.String()); err != nil {
		t.Fatal(err)
	}
	has("after the rule", true)

	evaluate := func() {
		t.Helper()
		if err := svc.EvaluateAsset(f.ctx, f.tenant, asset, []string{"env:dev"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	evaluate()
	has("after a tag change", true)

	f.exec(`DELETE FROM asset_group_members WHERE asset_id = $1`, asset.String())
	evaluate()
	has("after it left the asset group", false)

	f.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, f.group.String(), asset.String())
	if ids, err := repo.ListAssetGroupIDsOfAsset(f.ctx, f.tenant, asset); err != nil || !slices.Equal(ids, []shared.ID{f.group}) {
		t.Fatalf("asset groups = %v %v", ids, err)
	}
	if ids, err := repo.ListAssetGroupIDsOfAsset(f.ctx, other, asset); err != nil || len(ids) != 0 {
		t.Fatalf("another tenant reads %v %v", ids, err)
	}
}

// Taking access away on purpose is one database statement: removing a person from a
// team, an asset from a team, or the team itself ends the access with it. When the
// access cannot be taken, the action fails and nothing looks done.
func TestTeamRemovals_AccessGoesWithThem_DB(t *testing.T) {
	f := newRuleFixture(t)
	repo, groups := NewAccessControlRepository(&DB{DB: f.db}), NewGroupRepository(&DB{DB: f.db})
	for name, act := range map[string]func(team, member, asset shared.ID) error{
		"person": func(team, member, _ shared.ID) error { return groups.RemoveMember(f.ctx, team, member) },
		"asset":  func(team, _, asset shared.ID) error { return repo.DeleteAssetOwner(f.ctx, asset, team) },
		"team":   func(team, _, _ shared.ID) error { return groups.Delete(f.ctx, f.tenant, team) },
	} {
		t.Run(name, func(t *testing.T) {
			member := seedGroupsUser(f.ctx, t, f.db, "team-removal-"+shared.NewID().String()+".test")
			asset, team := shared.NewID(), shared.NewID()
			f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'domain')`, asset.String(), f.tenant.String(), asset.String()+".example.com")
			f.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member') ON CONFLICT DO NOTHING`, member.String(), f.tenant.String())
			f.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Team', $3)`, team.String(), f.tenant.String(), "t-"+team.String())
			f.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, team.String(), member.String())
			f.exec(`INSERT INTO asset_owners (id, asset_id, group_id, ownership_type) VALUES ($1, $2, $3, 'primary')`, shared.NewID().String(), asset.String(), team.String())
			state := func() (rows, sees int) {
				t.Helper()
				if err := f.db.QueryRowContext(f.ctx, `SELECT (SELECT count(*) FROM asset_owners ao JOIN group_members gm ON gm.group_id = ao.group_id WHERE ao.group_id = $1),
					(SELECT count(*) FROM user_accessible_assets WHERE user_id = $2 AND asset_id = $3)`, team.String(), member.String(), asset.String()).Scan(&rows, &sees); err != nil {
					t.Fatal(err)
				}
				return rows, sees
			}
			if rows, sees := state(); rows != 1 || sees != 1 {
				t.Fatalf("before: %d %d", rows, sees)
			}

			// The database refuses to take this person's access away.
			trigger := "test_keep_" + strings.ReplaceAll(member.String(), "-", "")
			owner := testdb.OpenMigrator(t)
			for _, q := range []string{
				fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$`, trigger),
				fmt.Sprintf(`CREATE TRIGGER %s BEFORE DELETE ON user_accessible_assets FOR EACH ROW WHEN (OLD.user_id = '%s') EXECUTE FUNCTION %s()`, trigger, member.String(), trigger),
			} {
				if _, err := owner.ExecContext(f.ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			drop := func() { _, _ = owner.ExecContext(f.ctx, fmt.Sprintf(`DROP FUNCTION IF EXISTS %s() CASCADE`, trigger)) }
			t.Cleanup(drop)
			if err := act(team, member, asset); err == nil {
				t.Error("the action reports success though the access stays")
			}
			if rows, sees := state(); rows != 1 || sees != 1 {
				t.Errorf("after the failure: %d %d, want nothing changed", rows, sees)
			}

			drop()
			if err := act(team, member, asset); err != nil {
				t.Fatal(err)
			}
			if rows, sees := state(); rows != 0 || sees != 0 {
				t.Errorf("after: %d %d, want no access", rows, sees)
			}
		})
	}
}
