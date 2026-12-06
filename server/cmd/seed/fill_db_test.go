package main

// Against a migrated database (DATABASE_URL, name ending in _test): the
// schema filler writes only into the synthetic tenant. Every tenant and
// child table of another organization keeps exactly its rows, and the guard
// refuses an organization that has a real member.

import (
	"context"
	"database/sql"
	"fmt"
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
