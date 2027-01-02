package main

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// The upgrade that makes "This platform" serve one named organization: one
// organization keeps running, several stay off, nothing installed stays so,
// and running the migration again changes nothing.
func TestTenableConnectorNamedUpgrade(t *testing.T) {
	const dir = "../../migrations"
	notice := func(db *sql.DB) string {
		var out strings.Builder
		tenableConnectorNotice(t.Context(), db, time.Minute, func(f string, a ...any) { fmt.Fprintf(&out, f+"\n", a...) })
		return out.String()
	}
	if got := notice(testdb.EmptyDatabase(t, "connector_notice_empty")); got != "" {
		t.Errorf("a new installation is told %q, want nothing", got)
	}

	for _, tc := range []struct {
		name      string
		orgs      []string
		installed bool
		want      string
		named     bool
	}{
		{"one organization", []string{"a"}, true, "keep running", true},
		{"several organizations", []string{"a", "b"}, true, "do not run until", false},
		{"not installed", []string{"a"}, false, "do not run until", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testdb.PrivateDatabase(t, "connector_named", dir)
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := db.ExecContext(t.Context(), q, args...); err != nil {
					t.Fatal(err)
				}
			}
			for _, org := range tc.orgs {
				exec(`INSERT INTO tenants (id, name, slug) VALUES (md5($1::text)::uuid, 'Secret ' || $1, 'connector-' || $1)`, org)
			}
			if tc.installed {
				exec(`INSERT INTO platform_settings (key, value) VALUES ('connector.tenable_sc_bundled',
					jsonb_build_object('tenant_id', md5('a')::uuid::text, 'sensor_id', md5('s')::uuid::text))`)
			}
			if got := notice(db); got != "" {
				t.Errorf("no connection is placed on the platform, told %q", got)
			}
			exec(`INSERT INTO integrations (tenant_id, name, category, provider, config)
				VALUES (md5('a')::uuid, 'Secret connection', 'security', 'tenable', '{"placement":"platform"}')`)
			got := notice(db)
			if !strings.Contains(got, "1 connections") || !strings.Contains(got, tc.want) || strings.Contains(got, "Secret") {
				t.Errorf("notice: %q", got)
			}

			v := testdb.MigrationVersion(t, dir, "tenable_connector_named")
			state := func() (named bool, org string, version int) {
				t.Helper()
				err := db.QueryRowContext(t.Context(), `SELECT COALESCE((value ->> 'named')::boolean, false), value ->> 'tenant_id', version
					FROM platform_settings WHERE key = 'connector.tenable_sc_bundled'`).Scan(&named, &org, &version)
				if err != nil {
					t.Fatal(err)
				}
				return named, org, version
			}
			testdb.Migrate(t, db, dir, v, v, false)
			if !tc.installed {
				var n int
				if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM platform_settings WHERE key = 'connector.tenable_sc_bundled'`).Scan(&n); err != nil || n != 0 {
					t.Fatalf("the migration installed a connector: %d rows, %v", n, err)
				}
				return
			}
			named, org, version := state()
			if named != tc.named || org == "" {
				t.Errorf("named %v of %q, want named %v and the organization kept", named, org, tc.named)
			}
			if tc.named && notice(db) != "" {
				t.Errorf("once named, told %q", notice(db))
			}
			testdb.Migrate(t, db, dir, v, v, false)
			if n2, o2, v2 := state(); n2 != named || o2 != org || v2 != version {
				t.Errorf("a second run changed the setting: %v %q %d", n2, o2, v2)
			}
		})
	}
}
