package postgres

import (
	"context"
	"database/sql"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// realAssetCount is what the asset list of this account holds, by the rule the
// lists use (ScopeSQL), without deleted and out-of-scope assets.
func realAssetCount(ctx context.Context, t *testing.T, db *sql.DB, tenant, user shared.ID, unrestricted bool) int {
	t.Helper()
	cond, args := filterspec.ScopeSQL("a.id", &shared.DataScope{UserID: user, TenantID: tenant, Unrestricted: unrestricted}, 1)
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM assets a WHERE a.tenant_id = $3 AND a.deleted_at IS NULL
		AND NOT out_of_scope_hides(a.out_of_scope_kind) AND `+cond, append(args, tenant.String())...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The People page and the access review say how much each account sees. It
// must be what that account's asset list really holds.
func TestAccessSees_MatchesTheAssetReadRule(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%v\n%s", err, query)
		}
	}
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	user := func() shared.ID {
		id := seedGroupsUser(ctx, t, db, "sees.test")
		addTenantMember(ctx, t, db, tenant, id)
		return id
	}
	full, teamOnly, direct, none, several, suspended, outsider := user(), user(), user(), user(), user(), user(), user()
	// In the private program, but owning no asset.
	hunter := user()
	exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		full.String(), tenant.String(), role.AdminRoleID.String())

	team := func(name string, members ...shared.ID) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1::uuid, $2, $3, $1::text)`, id.String(), tenant.String(), name)
		for _, m := range members {
			exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, id.String(), m.String())
		}
		return id
	}
	blue := team("Blue", teamOnly, several, suspended)
	red := team("Red", several)

	assets := make([]shared.ID, 8)
	for i := range assets {
		assets[i] = seedOwnedAsset(ctx, t, db, tenant, nil)
	}
	owns := func(g shared.ID, list ...int) {
		for _, i := range list {
			exec(`INSERT INTO asset_owners (asset_id, group_id, ownership_type) VALUES ($1, $2, 'primary')`,
				assets[i].String(), g.String())
		}
	}
	// 2 and 3 are in both teams: the person in both counts them once.
	owns(blue, 0, 1, 2, 3, 4, 5)
	owns(red, 2, 3, 6)
	exec(`INSERT INTO asset_access_grants (tenant_id, asset_id, user_id) VALUES ($1, $2, $3), ($1, $4, $3)`,
		tenant.String(), assets[0].String(), direct.String(), assets[7].String())
	exec(`UPDATE assets SET deleted_at = now() WHERE id = $1`, assets[3].String())
	exec(`UPDATE assets SET out_of_scope_kind = 'retired', out_of_scope_since = now() WHERE id = $1`, assets[4].String())
	exec(`UPDATE assets SET out_of_scope_kind = 'do_not_scan', out_of_scope_since = now() WHERE id = $1`, assets[5].String())
	// Asset 1 belongs to a private bug bounty program whose group only
	// teamOnly is in.
	program := shared.NewID()
	hunters := team("Hunters", teamOnly, hunter)
	exec(`INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility, group_id)
		VALUES ($1, $2, 'p', repeat('a', 64), 'private', $3)`, program.String(), tenant.String(), hunters.String())
	exec(`UPDATE assets SET program_only = TRUE WHERE id = $1`, assets[1].String())
	exec(`INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`,
		tenant.String(), assets[1].String(), program.String())

	exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, assigned_to)
		VALUES ($1, $2, 'manual', 't', 'm', 'high', 'sees-1', 'new', $3),
		       ($1, $2, 'manual', 't', 'm', 'high', 'sees-2', 'resolved', $3)`,
		tenant.String(), assets[0].String(), none.String())
	// Open findings on the private program's asset: one for a person who is
	// in the program, one for a person who is not and so cannot read it.
	exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, assigned_to)
		VALUES ($1, $2, 'manual', 't', 'm', 'high', 'sees-3', 'new', $3),
		       ($1, $2, 'manual', 't', 'm', 'high', 'sees-4', 'new', $4)`,
		tenant.String(), assets[1].String(), hunter.String(), none.String())
	exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, suspended.String())

	if err := NewAccessControlRepository(&DB{DB: db}).RefreshUserAccessibleAssetsForTenant(ctx, tenant); err != nil {
		t.Fatal(err)
	}

	everyone := []shared.ID{full, teamOnly, direct, none, several, suspended}
	got, err := accessSees(ctx, db, tenant, everyone, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !got[full].Everything || got[full].Assets != 0 {
		t.Errorf("full access = %+v", got[full])
	}
	for name, u := range map[string]shared.ID{"team only": teamOnly, "direct grant": direct, "no access": none, "several teams": several} {
		want := realAssetCount(ctx, t, db, tenant, u, false)
		if got[u].Everything || got[u].Assets != want {
			t.Errorf("%s: sees %+v, the asset list holds %d", name, got[u], want)
		}
	}
	// The numbers themselves, so that an empty scope cannot pass.
	for name, c := range map[string]struct {
		id   shared.ID
		want int
	}{"team only": {teamOnly, 4}, "direct grant": {direct, 2}, "no access": {none, 0}, "several teams": {several, 4}, "suspended": {suspended, 0}} {
		if got[c.id].Assets != c.want {
			t.Errorf("%s: %d assets, want %d", name, got[c.id].Assets, c.want)
		}
	}
	if !slices.Equal(got[several].Teams, []string{"Blue", "Red"}) {
		t.Errorf("teams = %v", got[several].Teams)
	}
	if got[none].Findings != 1 {
		t.Errorf("assigned findings = %d, want the one that is still open", got[none].Findings)
	}

	// Findings on the private program's asset follow the same rule as the
	// asset: counted for a reader who may know of it, not otherwise.
	var nobodyID shared.ID
	for name, c := range map[string]struct {
		viewer *shared.ID
		want   int
	}{"owner": {nil, 1}, "outsider": {&outsider, 0}, "stored copy": {&nobodyID, 0}} {
		seen, err := accessSees(ctx, db, tenant, []shared.ID{hunter, none}, c.viewer)
		if err != nil {
			t.Fatal(err)
		}
		if seen[hunter].Findings != c.want || seen[none].Findings != 1 {
			t.Errorf("%s reads findings: program member %d (want %d), outside it %d (want 1)",
				name, seen[hunter].Findings, c.want, seen[none].Findings)
		}
	}

	// A reader outside the private program gets no count of its asset, not
	// even through somebody who is in it.
	for name, viewer := range map[string]shared.ID{"outsider": outsider, "stored copy": {}} {
		seen, err := accessSees(ctx, db, tenant, []shared.ID{teamOnly}, &viewer)
		if err != nil {
			t.Fatal(err)
		}
		if seen[teamOnly].Assets != 3 {
			t.Errorf("%s reads %d assets of the program member, want 3", name, seen[teamOnly].Assets)
		}
	}

	// Another organization learns nothing.
	foreign, err := accessSees(ctx, db, other, everyone, nil)
	if err != nil {
		t.Fatal(err)
	}
	for u, s := range foreign {
		if s.Everything || s.Assets != 0 || len(s.Teams) != 0 || s.Findings != 0 {
			t.Errorf("other organization reads %+v for %s", s, u)
		}
	}
}

// One page of the review: a small organization on every run, and with
// ACCESS_SEES_SCALE=1 a timed one of 500 members and 100,000 assets. That one
// seeds 10 million rows and needs a superuser, who skips the foreign key
// triggers while seeding.
func TestAccessSees_APageAtScale(t *testing.T) {
	full := os.Getenv("ACCESS_SEES_SCALE") == "1"
	members, assets := 60, 1000
	if full {
		members, assets = 500, 100000
	}
	ctx := context.Background()
	db := openGroupsDB(t)
	tenant := seedTestTenant(ctx, t, db)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%v\n%s", err, query)
		}
	}
	tid := tenant.String()
	tag := "scale-" + tid
	exec(`INSERT INTO users (id, email, name) SELECT gen_random_uuid(), g || '@' || $1, 'Person ' || g FROM generate_series(1, $2::int) g`, tag, members)
	exec(`INSERT INTO tenant_members (user_id, tenant_id, role) SELECT id, $1::uuid, 'member' FROM users WHERE email LIKE '%@' || $2`, tid, tag)
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type) SELECT gen_random_uuid(), $1::uuid, 'a' || g, 'host' FROM generate_series(1, $2::int) g`, tid, assets)
	exec(`UPDATE assets SET deleted_at = now() WHERE tenant_id = $1 AND right(name, 2) = '07'`, tid)
	// Every member reaches a fifth of the estate: 10 million scope rows at
	// full size.
	// Turning the triggers off is for the schema owner, not the app role.
	owner, err := sql.Open("postgres", testdb.MigratorURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	// Removed without the foreign key triggers too: cascading 10 million rows
	// one account at a time takes many minutes.
	t.Cleanup(func() {
		tx, err := owner.BeginTx(context.Background(), nil)
		if err != nil {
			return
		}
		defer func() { _ = tx.Rollback() }()
		if full {
			if _, err := tx.ExecContext(context.Background(), `SET LOCAL session_replication_role = replica`); err != nil {
				return
			}
		}
		for _, q := range []string{
			`DELETE FROM user_accessible_assets WHERE tenant_id = '` + tid + `'`,
			`DELETE FROM assets WHERE tenant_id = '` + tid + `'`,
			`DELETE FROM tenant_members WHERE tenant_id = '` + tid + `'`,
			`DELETE FROM users WHERE email LIKE '%@` + tag + `'`,
		} {
			if _, err := tx.ExecContext(context.Background(), q); err != nil {
				return
			}
		}
		_ = tx.Commit()
	})
	seed, err := owner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = seed.Rollback() }()
	if full {
		if _, err := seed.ExecContext(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			t.Fatalf("needs a superuser to seed: %v", err)
		}
	}
	if _, err := seed.ExecContext(ctx, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
		SELECT m.user_id, m.tenant_id, a.id, 'secondary'
		FROM (SELECT user_id, tenant_id, row_number() OVER (ORDER BY user_id) AS n FROM tenant_members WHERE tenant_id = $1) m
		JOIN (SELECT id, row_number() OVER (ORDER BY id) AS n FROM assets WHERE tenant_id = $1) a ON a.n % 5 = m.n % 5`, tid); err != nil {
		t.Fatal(err)
	}
	if err := seed.Commit(); err != nil {
		t.Fatal(err)
	}
	if full {
		exec(`VACUUM ANALYZE user_accessible_assets`)
	}
	exec(`ANALYZE users, tenant_members, assets`)

	repo := NewAccessReviewRepository(&DB{DB: db})
	var ids []shared.ID
	rows, err := db.QueryContext(ctx, `SELECT user_id FROM tenant_members WHERE tenant_id = $1 ORDER BY user_id LIMIT 50`, tid)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	if err := collectRows(rows, func() error {
		var s string
		if err := rows.Scan(&s); err != nil {
			return err
		}
		ids = append(ids, shared.MustIDFromString(s))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	best := time.Hour
	for range 3 {
		start := time.Now()
		got, err := repo.Sees(ctx, tenant, ids, nil)
		took := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 50 || got[ids[0]].Assets < assets/5*95/100 {
			t.Fatalf("got %d rows, first %+v", len(got), got[ids[0]])
		}
		best = min(best, took)
	}
	t.Logf("sees for a page of 50: %s", best)
	if full && best > 300*time.Millisecond {
		t.Errorf("a page takes %s, want under 300ms", best)
	}
}
