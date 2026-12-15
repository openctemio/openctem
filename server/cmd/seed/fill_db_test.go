package main

// Against a migrated database (DATABASE_URL, name ending in _test): the
// schema filler writes only into the synthetic tenant. Every tenant and
// child table of another organization keeps exactly its rows, and the guard
// refuses an organization that has a real member.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	url := testdb.URL()
	if url == "" {
		testdb.Skipf(t, "DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		testdb.Skipf(t, "database unreachable: %v", err)
	}
	return db
}

func mkTenant(t *testing.T, db *sql.DB, slug, email string) string {
	t.Helper()
	tid, uid := uuid.NewString(), uuid.NewString()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)", []any{tid, slug, slug}},
		{"INSERT INTO users (id, email) VALUES ($1, $2)", []any{uid, email}},
		{"INSERT INTO tenant_members (tenant_id, user_id, role) VALUES ($1, $2, 'owner')", []any{tid, uid}},
	} {
		if _, err := db.ExecContext(context.Background(), q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), "DELETE FROM tenants WHERE id = $1", tid)
		_, _ = db.ExecContext(context.Background(), "DELETE FROM users WHERE id = $1", uid)
	})
	return tid
}

func countsFor(t *testing.T, db *sql.DB, f *Filler, tenantID string) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	for _, name := range f.S.SortedNames() {
		scope := f.scopeOf(name, 0)
		if scope == "" {
			continue
		}
		var n int64
		//nolint:gosec // G201: identifiers come from the catalog and are quoted
		q := fmt.Sprintf("SELECT count(*) FROM %s x WHERE %s", quoteIdent(name), scope)
		if err := db.QueryRowContext(context.Background(), q, pq.Array([]string{tenantID})).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", name, err)
		}
		out[name] = n
	}
	return out
}

func TestFillerWritesOnlyIntoTheSyntheticTenant(t *testing.T) {
	db := openTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	suffix := uuid.NewString()[:8]
	synth := mkTenant(t, db, "seedfull-dbtest-"+suffix, "owner."+suffix+"@seedfull.example.com")
	other := mkTenant(t, db, "other-org-"+suffix, "owner."+suffix+"@example.org.not-reserved.zz")

	if _, err := tenantGuard(ctx, db, "seedfull-dbtest-"+suffix); err != nil {
		t.Fatalf("guard refused the synthetic tenant: %v", err)
	}
	if _, err := tenantGuard(ctx, db, "other-org-"+suffix); err == nil {
		t.Fatal("guard accepted a tenant that is not seedfull-*")
	}

	s, err := LoadSchema(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	f := &Filler{DB: db, S: s, Gen: &ValueGen{Seed: 1, Now: time.Now().UTC()}, TenantID: synth, Rows: 2}
	f.scopes = map[string]string{}
	before := countsFor(t, db, f, other)

	if err := f.Run(ctx); err != nil {
		t.Fatal(err)
	}
	after := countsFor(t, db, f, other)
	for name, n := range before {
		if after[name] != n {
			t.Errorf("%s: other tenant had %d rows, now %d", name, n, after[name])
		}
	}
	mine := countsFor(t, db, f, synth)
	for _, name := range []string{"assets", "groups", "scope_targets"} {
		if _, ok := mine[name]; ok && mine[name] == 0 {
			t.Errorf("%s: no rows for the synthetic tenant (%+v)", name, f.Results[name])
		}
	}
}

func TestGuardRefusesAnOrganizationWithARealMember(t *testing.T) {
	db := openTestDB(t)
	suffix := uuid.NewString()[:8]
	tid := mkTenant(t, db, "seedfull-mixed-"+suffix, "owner."+suffix+"@seedfull.example.com")
	uid := uuid.NewString()
	if _, err := db.ExecContext(context.Background(), "INSERT INTO users (id, email) VALUES ($1, $2)", uid, "person."+suffix+"@mail.not-reserved.zz"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), "DELETE FROM users WHERE id = $1", uid) })
	if _, err := db.ExecContext(context.Background(), "INSERT INTO tenant_members (tenant_id, user_id, role) VALUES ($1, $2, 'member')", tid, uid); err != nil {
		t.Fatal(err)
	}
	if _, err := tenantGuard(context.Background(), db, "seedfull-mixed-"+suffix); err == nil {
		t.Fatal("guard accepted a seedfull tenant with a real member")
	}
}

// platformPredicate selects the rows of table t that belong to the
// platform: rows without a tenant, rows of the system tenant, every row of a
// platform-wide table, and child rows whose owning parent is one of those.
// $1, when used, is every tenant except the system tenant.
func platformPredicate(f *Filler, t *Table) (pred string, usesTenants bool) {
	scope := f.scopeOf(t.Name, 0)
	switch {
	case t.HasTenant:
		return "x.tenant_id IS NULL OR x.tenant_id <> ALL($1::uuid[])", true
	case scope == "":
		return "true", false
	default:
		return "NOT (" + scope + ")", true
	}
}

// platformSnapshot fingerprints every platform row (count and a digest of
// the rows' text form) per table.
func platformSnapshot(t *testing.T, db *sql.DB, f *Filler) map[string]string {
	t.Helper()
	ctx := context.Background()
	real, err := queryStrings(ctx, db, "SELECT id::text FROM tenants WHERE id <> $1::uuid", systemTenantID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, name := range f.S.SortedNames() {
		var n int64
		var digest string
		pred, usesTenants := platformPredicate(f, f.S.Tables[name])
		args := []any{}
		if usesTenants {
			args = append(args, pq.Array(real))
		}
		//nolint:gosec // G201: identifiers come from the catalog and are quoted; values are bind arguments
		q := fmt.Sprintf(`SELECT count(*), coalesce(md5(string_agg(md5(x::text), ',' ORDER BY md5(x::text))), '')
FROM %s x WHERE %s`, quoteIdent(name), pred)
		if err := db.QueryRowContext(ctx, q, args...).Scan(&n, &digest); err != nil {
			t.Fatalf("snapshot %s: %v", name, err)
		}
		out[name] = fmt.Sprintf("%d rows %s", n, digest)
	}
	return out
}

// systemRoleGrants lists the permissions of every role without a tenant or
// of the system tenant, one "role:permission" entry per grant.
func systemRoleGrants(t *testing.T, db *sql.DB) []string {
	t.Helper()
	out, err := queryStrings(context.Background(), db, `
SELECT r.slug || ':' || rp.permission_id::text FROM role_permissions rp JOIN roles r ON r.id = rp.role_id
WHERE r.tenant_id IS NULL OR r.tenant_id = $1::uuid ORDER BY 1`, systemTenantID)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A full fill (every table, top-up rows included) must not add, change or
// remove a single platform row, and the built-in roles keep exactly their
// permissions. Runs in a private database: it reasons about whole tables.
func TestFillLeavesPlatformRowsAlone(t *testing.T) {
	db := testdb.PrivateDatabase(t, "seedplatform", "../../migrations")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	suffix := uuid.NewString()[:8]
	slug := "seedfull-platform-" + suffix
	mkTenant(t, db, slug, "owner."+suffix+"@seedfull.example.com")
	if err := databaseGuard(ctx, db); err != nil {
		t.Fatalf("preflight refused a database with only synthetic tenants: %v", err)
	}
	tid, err := tenantGuard(ctx, db, slug)
	if err != nil {
		t.Fatal(err)
	}
	s, err := LoadSchema(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	f := &Filler{DB: db, S: s, Gen: &ValueGen{Seed: 7, Now: time.Now().UTC().Truncate(time.Hour)}, TenantID: tid, TenantIDs: []string{tid}, Rows: 2, TopUp: true}
	f.scopes = map[string]string{}
	beforeGrants := systemRoleGrants(t, db)
	if len(beforeGrants) == 0 {
		t.Fatal("the migrations seed no built-in role permissions: the guard would prove nothing")
	}
	before := platformSnapshot(t, db, f)

	if err := f.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.Run(ctx); err != nil { // a rerun (top-up path) must not touch them either
		t.Fatal(err)
	}

	after := platformSnapshot(t, db, f)
	for name, b := range before {
		if after[name] != b {
			t.Errorf("platform rows of %s changed: before %s, after %s (%+v)", name, b, after[name], f.Results[name])
		}
	}
	if afterGrants := systemRoleGrants(t, db); strings.Join(afterGrants, "\n") != strings.Join(beforeGrants, "\n") {
		t.Errorf("built-in role permissions changed: %d grants before, %d after", len(beforeGrants), len(afterGrants))
	}
	// and no row the filler wrote claims to be a system or built-in row
	for _, name := range s.SortedNames() {
		tbl := s.Tables[name]
		if !tbl.HasTenant {
			continue
		}
		for _, c := range tbl.Columns {
			systemFlag := reSystemFlag.MatchString(c.Name) || (c.Name == "is_default" && hasSystemFlag(tbl))
			if c.UDT != udtBool || !systemFlag {
				continue
			}
			var n int
			//nolint:gosec // G201: identifiers come from the catalog and are quoted
			q := fmt.Sprintf("SELECT count(*) FROM %s WHERE tenant_id = $1 AND %s", quoteIdent(name), quoteIdent(c.Name))
			if err := db.QueryRowContext(ctx, q, tid).Scan(&n); err != nil {
				t.Fatalf("%s.%s: %v", name, c.Name, err)
			}
			if n > 0 {
				t.Errorf("%s: %d synthetic row(s) with %s set", name, n, c.Name)
			}
		}
	}
	inserted := 0
	for _, r := range f.Results {
		inserted += r.Inserted
	}
	if inserted == 0 {
		t.Fatal("the filler wrote nothing: the guard would prove nothing")
	}
}

// The preflight refuses a database that holds any organization other than
// the system tenant and synthetic seedfull-* ones.
func TestDatabaseGuardRefusesARealOrganization(t *testing.T) {
	db := testdb.PrivateDatabase(t, "seedpreflight", "../../migrations")
	ctx := context.Background()
	suffix := uuid.NewString()[:8]
	mkTenant(t, db, "seedfull-pre-"+suffix, "owner."+suffix+"@seedfull.example.com")
	if err := databaseGuard(ctx, db); err != nil {
		t.Fatalf("preflight refused a database with only synthetic tenants: %v", err)
	}
	mkTenant(t, db, "acme-"+suffix, "owner."+suffix+"@example.org.not-reserved.zz")
	if err := databaseGuard(ctx, db); err == nil {
		t.Fatal("preflight accepted a database with a real organization")
	}
}
