package postgres

import (
	"context"
	"database/sql"
	"net/url"
	"sort"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// The owner chain of "Assign to owners": the earliest primary and secondary
// user owners that are active members, the primary and secondary group owners
// that are active groups of the tenant; stakeholders, non-members, inactive
// groups and another tenant's assets never count. The no_owner filter is the
// queue the chain leaves behind.
func TestAssigneeChains_AndTheNoOwnerQueue(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewAccessControlRepository(&DB{DB: db})

	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	p := seedGroupsUser(ctx, t, db, "chain.test")
	s := seedGroupsUser(ctx, t, db, "chain.test")
	gone := seedGroupsUser(ctx, t, db, "chain.test")
	addTenantMember(ctx, t, db, tenant, p)
	addTenantMember(ctx, t, db, tenant, s)
	addTenantMember(ctx, t, db, tenant, gone)
	if _, err := db.ExecContext(ctx, `UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, gone.String()); err != nil {
		t.Fatal(err)
	}
	team, idle := shared.NewID(), shared.NewID()
	for _, g := range []struct {
		id, tenant shared.ID
		active     bool
	}{{team, tenant, true}, {idle, tenant, false}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO groups (id, tenant_id, name, slug, is_active) VALUES ($1, $2, 'g', $3, $4)`,
			g.id.String(), g.tenant.String(), "chain-"+g.id.String(), g.active); err != nil {
			t.Fatal(err)
		}
	}

	full := seedOwnedAsset(ctx, t, db, tenant, nil)
	sec := seedOwnedAsset(ctx, t, db, tenant, nil)
	teamOnly := seedOwnedAsset(ctx, t, db, tenant, nil)
	bare := seedOwnedAsset(ctx, t, db, tenant, nil)
	foreign := seedOwnedAsset(ctx, t, db, other, nil)
	user := func(asset, u shared.ID, typ string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, $3)`,
			asset.String(), u.String(), typ); err != nil {
			t.Fatal(err)
		}
	}
	group := func(asset, g shared.ID, typ string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `INSERT INTO asset_owners (asset_id, group_id, ownership_type) VALUES ($1, $2, $3)`,
			asset.String(), g.String(), typ); err != nil {
			t.Fatal(err)
		}
	}
	user(full, p, "primary")
	user(full, s, "secondary")
	group(full, team, "primary")
	user(sec, gone, "primary")
	user(sec, s, "secondary")
	group(teamOnly, idle, "primary")
	group(teamOnly, team, "secondary")
	user(bare, p, "stakeholder")
	user(foreign, p, "primary")

	chains, err := repo.GetAssigneeChainsByAssetIDs(ctx, tenant, []shared.ID{full, sec, teamOnly, bare, foreign})
	if err != nil {
		t.Fatal(err)
	}
	eq := func(got *shared.ID, want *shared.ID) bool {
		return (got == nil && want == nil) || (got != nil && want != nil && *got == *want)
	}
	c := chains[full]
	if !eq(c.PrimaryUser, &p) || !eq(c.SecondaryUser, &s) || !eq(c.PrimaryGroup, &team) || c.SecondaryGroup != nil {
		t.Errorf("full chain = %+v", c)
	}
	if c := chains[sec]; c.PrimaryUser != nil || !eq(c.SecondaryUser, &s) {
		t.Errorf("a suspended member counted as the primary owner: %+v", c)
	}
	if c := chains[teamOnly]; c.PrimaryGroup != nil || !eq(c.SecondaryGroup, &team) || c.PrimaryUser != nil {
		t.Errorf("team chain = %+v (an inactive group counts as no owner)", c)
	}
	if _, ok := chains[bare]; ok {
		t.Errorf("a stakeholder counted as an owner: %+v", chains[bare])
	}
	if _, ok := chains[foreign]; ok {
		t.Error("another tenant's asset returned a chain")
	}

	// The queue: unassigned, not routed to a team, no responsible owner.
	fBare := seedGroupFinding(ctx, t, db, tenant, bare, "CVE-2099-2001", "high", nil)
	routed := seedGroupFinding(ctx, t, db, tenant, bare, "CVE-2099-2002", "high", nil)
	seedGroupFinding(ctx, t, db, tenant, bare, "CVE-2099-2003", "high", &p)
	seedGroupFinding(ctx, t, db, tenant, full, "CVE-2099-2004", "high", nil)
	fIdle := seedGroupFinding(ctx, t, db, tenant, seedOwnedAssetWithGroup(ctx, t, db, tenant, idle), "CVE-2099-2005", "high", nil)
	seedGroupFinding(ctx, t, db, other, foreign, "CVE-2099-2006", "high", nil)
	if _, err := db.ExecContext(ctx, `INSERT INTO finding_group_assignments (tenant_id, finding_id, group_id) VALUES ($1, $2, $3)`,
		tenant.String(), routed.String(), team.String()); err != nil {
		t.Fatal(err)
	}
	spec, err := filterspec.ParseValues(url.Values{"no_owner": {"true"}}, vulnerability.FindingFields, filterspec.Options{})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: shared.NewID(), IsAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	w, err := filterspec.Compile(spec, vulnerability.FindingFields, actor)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := db.QueryContext(ctx, "SELECT id::text FROM findings WHERE "+w.SQL, w.Args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		got = append(got, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{fBare.String(), fIdle.String()}
	sort.Strings(got)
	sort.Strings(want)
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("no_owner = %v, want %v (the bare and the inactive-group findings)", got, want)
	}
}

func seedOwnedAssetWithGroup(ctx context.Context, t *testing.T, db *sql.DB, tenantID, groupID shared.ID) shared.ID {
	t.Helper()
	id := seedOwnedAsset(ctx, t, db, tenantID, nil)
	if _, err := db.ExecContext(ctx, `INSERT INTO asset_owners (asset_id, group_id, ownership_type) VALUES ($1, $2, 'primary')`,
		id.String(), groupID.String()); err != nil {
		t.Fatal(err)
	}
	return id
}
