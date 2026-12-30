package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// release writes a migrations directory shipping the given versions.
func release(t *testing.T, stems ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, stem := range stems {
		for _, way := range []string{"up", "down"} {
			if err := os.WriteFile(filepath.Join(dir, stem+"."+way+".sql"), []byte("SELECT 1;"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

// scratch is an empty database and its URL.
func scratch(t *testing.T) (*sql.DB, string) {
	t.Helper()
	db := testdb.EmptyDatabase(t, "migrate_check")
	var name string
	if err := db.QueryRowContext(context.Background(), `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(testdb.AdminURL())
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return db, u.String()
}

// state is everything the two tracking tables hold.
func state(t *testing.T, db *sql.DB) string {
	t.Helper()
	var out string
	for _, q := range []string{
		`SELECT coalesce(string_agg(tablename, ',' ORDER BY tablename), '') FROM pg_tables WHERE schemaname = 'public'`,
		`SELECT coalesce((xpath('//text()', query_to_xml(format('SELECT %s AS x', CASE WHEN to_regclass('public.schema_migrations') IS NULL THEN $q$''$q$ ELSE $q$(SELECT string_agg(version || ' ' || dirty, ',') FROM schema_migrations)$q$ END), false, true, '')))[1]::text, '')`,
		`SELECT coalesce((xpath('//text()', query_to_xml(format('SELECT %s AS x', CASE WHEN to_regclass('public.schema_migrations_applied') IS NULL THEN $q$''$q$ ELSE $q$(SELECT string_agg(version::text, ',' ORDER BY version) FROM schema_migrations_applied)$q$ END), false, true, '')))[1]::text, '')`,
	} {
		var s string
		if err := db.QueryRowContext(context.Background(), q).Scan(&s); err != nil {
			t.Fatal(err)
		}
		out += s + ";"
	}
	return out
}

// check is the step a deployment runs before it grants rights on a database
// (deploy/docker-compose.yml, db-check before db-roles): it refuses a
// database with an applied migration this release does not ship, and changes
// nothing either way.
func TestCheck(t *testing.T) {
	old := release(t, "000001_a", "000002_b")
	newer := release(t, "000001_a", "000002_b", "000003_c")
	gap := release(t, "000001_a", "000003_c")

	const tracked = `CREATE TABLE schema_migrations (version bigint NOT NULL PRIMARY KEY, dirty boolean NOT NULL);`
	up := func(dir string) func(t *testing.T, db *sql.DB, dsn string) {
		return func(t *testing.T, _ *sql.DB, dsn string) {
			var out bytes.Buffer
			if code := run(context.Background(), []string{"-path", dir, "-database", dsn, "up"}, &out, &out); code != 0 {
				t.Fatalf("up: %s", out.String())
			}
		}
	}
	exec := func(q string) func(t *testing.T, db *sql.DB, dsn string) {
		return func(t *testing.T, db *sql.DB, _ string) {
			if _, err := db.ExecContext(context.Background(), q); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, db *sql.DB, dsn string)
		dir     string
		refused string // part of the refusal; empty: accepted
	}{
		{"a fresh database", func(*testing.T, *sql.DB, string) {}, old, ""},
		{"the same release", up(old), old, ""},
		{"an older release's database (the upgrade)", up(old), newer, ""},
		{"after a rollback inside the release", func(t *testing.T, db *sql.DB, dsn string) {
			up(newer)(t, db, dsn)
			var out bytes.Buffer
			if code := run(context.Background(), []string{"-path", newer, "-database", dsn, "down", "1"}, &out, &out); code != 0 {
				t.Fatalf("down: %s", out.String())
			}
		}, newer, ""},
		{"a newer release's database (the downgrade)", up(newer), old, "1 migration this release does not ship (000003)"},
		{"an applied version below the newest that is not shipped", up(newer), gap, "1 migration this release does not ship (000002)"},
		{"the earlier tool, a shipped version", exec(tracked + `INSERT INTO schema_migrations VALUES (2, false)`), old, ""},
		{"the earlier tool, a newer version", exec(tracked + `INSERT INTO schema_migrations VALUES (3, false)`), old, "(000003)"},
		{"dirty at a shipped version (up resumes it)", exec(tracked + `INSERT INTO schema_migrations VALUES (2, true)`), old, ""},
		{"a newer release failed midway", exec(tracked + `INSERT INTO schema_migrations VALUES (3, true)`), old, "(000003)"},
		{"versions the baseline replaced", exec(tracked + `CREATE TABLE schema_migrations_applied (version bigint PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now());
			INSERT INTO schema_migrations_applied (version, name) VALUES (2, 'x'), (5, 'baseline')`), release(t, "000005_baseline"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, dsn := scratch(t)
			tc.prepare(t, db, dsn)
			before := state(t, db)
			var out, errOut bytes.Buffer
			code := run(context.Background(), []string{"-path", tc.dir, "-database", dsn, "check"}, &out, &errOut)
			want := 0
			if tc.refused != "" {
				want = 1
			}
			if code != want {
				t.Fatalf("exit %d, want %d (stderr %q)", code, want, errOut.String())
			}
			if tc.refused != "" && !strings.Contains(errOut.String(), tc.refused) {
				t.Fatalf("stderr %q does not say %q", errOut.String(), tc.refused)
			}
			if after := state(t, db); after != before {
				t.Fatal(fmt.Sprintf("check changed the database: %q became %q", before, after))
			}
		})
	}
}
