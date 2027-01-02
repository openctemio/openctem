package postgres

import (
	"context"
	"database/sql"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// The figures counted per asset (asset list, asset figures, attack-path
// graph) read an index alone, not the findings of every asset on the page.
// Counted in rows fetched from the findings table, not in seconds.
func TestOpenFindingCountsPerAssetReadNoFindings_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "open_cover", "../../../migrations")
	db.SetMaxOpenConns(1)
	ctx := context.Background()
	tenant, other := shared.NewID(), shared.NewID()
	mustExec(t, db, `ALTER TABLE findings SET (autovacuum_enabled = false)`)
	for i, id := range []shared.ID{tenant, other} {
		mustExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, id.String(), []string{"mine", "other"}[i])
		mustExec(t, db, `INSERT INTO assets (tenant_id, name, asset_type) SELECT $1, 'host-' || g, 'host' FROM generate_series(1, 20) g`, id.String())
	}
	// 200 findings per asset, a quarter closed, in the order reports bring
	// them: the rows of one asset lie all over the table.
	mustExec(t, db, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, description, severity, fingerprint, status)
		SELECT a.tenant_id, a.id, 'va', 'n', 'm', repeat('d', 500), (ARRAY['critical', 'high', 'medium', 'low'])[1 + g % 4],
			a.id || '-' || g, CASE WHEN g % 4 = 0 THEN 'resolved' ELSE 'new' END
		FROM generate_series(1, 200) g, assets a ORDER BY g, a.id`)
	vacuumAllVisible(t, db, "findings")
	mustExec(t, db, `ANALYZE assets`)

	// A member who sees every asset, and an administrator: the member's count
	// also applies the campaign rule.
	member := shared.NewID()
	mustExec(t, db, `INSERT INTO users (id, email, name) VALUES ($1, 'member@example.com', 'm')`, member.String())
	mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) SELECT $1, tenant_id, id FROM assets WHERE tenant_id = $2`, member.String(), tenant.String())
	mustExec(t, db, `ANALYZE user_accessible_assets`)
	list := func(admin bool) (*filterspec.Where, context.Context) {
		t.Helper()
		actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: member, IsAdmin: admin,
			Scope: &shared.DataScope{TenantID: tenant, UserID: member, Unrestricted: admin}})
		if err != nil {
			t.Fatal(err)
		}
		spec, err := filterspec.ParseValues(url.Values{}, assetlist.Fields, filterspec.Options{})
		if err != nil {
			t.Fatal(err)
		}
		where, err := filterspec.Compile(spec, assetlist.Fields, actor)
		if err != nil {
			t.Fatal(err)
		}
		return where, shared.WithFindingViewer(ctx, shared.FindingViewer{UserID: member, Admin: admin})
	}
	countList := func(admin bool) func() (int, error) {
		where, ctx := list(admin)
		return func() (int, error) {
			res, err := NewAssetRepository(&DB{DB: db}).ListWhere(ctx, asset.WhereQuery{Where: where, PerPage: 100})
			n := 0
			for _, a := range res.Data {
				n += a.FindingCount()
			}
			return n, err
		}
	}
	repo := NewAssetRepository(&DB{DB: db})
	const wantOpen = 20 * 150
	for name, read := range map[string]func() (int, error){
		"asset list of an administrator": countList(true),
		"asset list of a member":         countList(false),
		"asset figures": func() (int, error) {
			s, err := repo.GetAggregateStats(ctx, tenant, asset.AccessScope{}, nil, nil, nil, "", nil, "")
			if err != nil {
				return 0, err
			}
			return s.FindingsTotal, nil
		},
		"attack-path graph": func() (int, error) {
			nodes, err := repo.ListAllNodes(ctx, tenant)
			n := 0
			for _, a := range nodes {
				n += a.FindingCount
			}
			return n, err
		},
	} {
		before := findingsTableRows(t, db)
		got, err := read()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != wantOpen {
			t.Errorf("%s counts %d open findings, want %d", name, got, wantOpen)
		}
		if rows := findingsTableRows(t, db) - before; rows > 0 {
			t.Errorf("%s fetched %d rows from the findings table, want none", name, rows)
		}
	}
}

// vacuumAllVisible vacuums until every page is marked visible to all, which an
// index-only scan needs. One VACUUM is not always enough: autovacuum working in
// the same database can hold a snapshot older than the rows, and then no page
// is marked.
func vacuumAllVisible(t *testing.T, db *sql.DB, table string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		mustExec(t, db, "VACUUM (ANALYZE) "+table)
		var pages, visible int
		if err := db.QueryRowContext(context.Background(),
			`SELECT relpages, relallvisible FROM pg_class WHERE oid = $1::regclass`, table).Scan(&pages, &visible); err != nil {
			t.Fatal(err)
		}
		if pages > 0 && visible >= pages {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d pages of %s are visible to all after 30 seconds", visible, pages, table)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// findingsTableRows is how many rows any scan has fetched from the findings
// table itself; what an index-only scan answers from the index is not in it.
func findingsTableRows(t *testing.T, db *sql.DB) (n int64) {
	t.Helper()
	mustExec(t, db, `SELECT pg_stat_force_next_flush()`)
	if err := db.QueryRowContext(context.Background(), `SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_user_tables WHERE relname = 'findings'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Autovacuum of findings starts after 2% of the rows; the down migration
// gives PostgreSQL's defaults back and leaves other options alone.
func TestFindingsAutovacuumOptions_DB(t *testing.T) {
	const dir = "../../../migrations"
	db := testdb.PrivateDatabase(t, "findings_vacuum", dir)
	options := func() string {
		t.Helper()
		var s string
		if err := db.QueryRowContext(context.Background(), `SELECT COALESCE(array_to_string(reloptions, ' '), '') FROM pg_class WHERE oid = 'findings'::regclass`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	check := func(want bool) {
		t.Helper()
		for _, o := range []string{"autovacuum_vacuum_scale_factor=0.02", "autovacuum_vacuum_insert_scale_factor=0.02", "autovacuum_analyze_scale_factor=0.02"} {
			if got := strings.Contains(options(), o); got != want {
				t.Errorf("findings options %q: %s present %v, want %v", options(), o, got, want)
			}
		}
	}
	check(true)
	mustExec(t, db, `ALTER TABLE findings SET (fillfactor = 95)`)
	v := testdb.MigrationVersion(t, dir, "findings_autovacuum_scale")
	testdb.Migrate(t, db, dir, v, v, true)
	check(false)
	if !strings.Contains(options(), "fillfactor=95") {
		t.Errorf("the down migration removed another option: %q", options())
	}
	testdb.Migrate(t, db, dir, v, v, false)
	check(true)

	// The counts per asset have one index: the one with the two columns the
	// work and informational parts read replaces the first one.
	present := func(name string) bool {
		t.Helper()
		var valid sql.NullBool
		if err := db.QueryRowContext(context.Background(), `SELECT (SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1))`, name).Scan(&valid); err != nil {
			t.Fatal(err)
		}
		return valid.Valid && valid.Bool
	}
	check2 := func(old, parts bool) {
		t.Helper()
		if got := present("idx_findings_asset_open_cover"); got != old {
			t.Errorf("idx_findings_asset_open_cover present %v, want %v", got, old)
		}
		if got := present("idx_findings_asset_open_parts"); got != parts {
			t.Errorf("idx_findings_asset_open_parts present %v, want %v", got, parts)
		}
	}
	check2(false, true)
	added := testdb.MigrationVersion(t, dir, "findings_asset_open_parts_index")
	dropped := testdb.MigrationVersion(t, dir, "findings_drop_asset_open_cover_index")
	testdb.Migrate(t, db, dir, dropped, dropped, true)
	check2(true, true)
	testdb.Migrate(t, db, dir, added, added, true)
	check2(true, false)
	testdb.Migrate(t, db, dir, added, added, false)
	testdb.Migrate(t, db, dir, dropped, dropped, false)
	check2(false, true)

	c := testdb.MigrationVersion(t, dir, "findings_asset_open_cover_index")
	for _, down := range []bool{true, false} {
		testdb.Migrate(t, db, dir, c, c, down)
		var valid sql.NullBool
		if err := db.QueryRowContext(context.Background(), `SELECT (SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass('idx_findings_asset_open_cover'))`).Scan(&valid); err != nil {
			t.Fatal(err)
		}
		if valid.Valid == down || valid.Bool == down {
			t.Errorf("after down=%v the index is %+v", down, valid)
		}
	}
}
