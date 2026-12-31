package postgres

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// The change mode arrives as "page" on every connection that exists, and takes
// nothing away: what asked before the upgrade still asks.
func TestMCPChangeModeMigration(t *testing.T) {
	const dir = "../../../migrations"
	db := testdb.PrivateDatabase(t, "mcpchange", dir)
	v := testdb.MigrationVersion(t, dir, "mcp_grant_change_mode")
	check := testdb.MigrationVersion(t, dir, "mcp_grant_change_mode_validate")
	testdb.Migrate(t, db, dir, check, check, true)
	testdb.Migrate(t, db, dir, v, v, true)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO tenants (id, name, slug, settings)
		VALUES ('11111111-1111-4111-8111-111111111111', 't', 't-mcp-change', '{"mcp":{"acts_mode":"ask_all"}}')`)
	exec(`INSERT INTO users (id, email, name) VALUES ('22222222-2222-4222-8222-222222222222', 'mcp-change@it.test', 'u')`)
	exec(`INSERT INTO mcp_oauth_clients (client_id, kind, name, redirect_uris)
		VALUES ('change', 'dynamic', 'change', ARRAY['https://x.example/cb'])`)
	exec(`INSERT INTO mcp_oauth_grants (tenant_id, user_id, client_ref, resource, scopes, expires_at, ask_first)
		SELECT '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222', id, 'r', ARRAY['s'], now() + interval '1 day', true
		FROM mcp_oauth_clients WHERE client_id = 'change'`)

	// Up, down and up again, twice.
	for range 2 {
		testdb.Migrate(t, db, dir, v, v, false)
		testdb.Migrate(t, db, dir, check, check, false)
		var valid bool
		if err := db.QueryRowContext(t.Context(), `SELECT convalidated FROM pg_constraint
			WHERE conname = 'mcp_oauth_grants_change_mode_check' AND conrelid = 'mcp_oauth_grants'::regclass`).Scan(&valid); err != nil || !valid {
			t.Fatalf("the change mode constraint is not validated: %t %v", valid, err)
		}
		var mode string
		var version int
		var askFirst bool
		if err := db.QueryRowContext(t.Context(), `SELECT change_mode, change_mode_version, ask_first FROM mcp_oauth_grants`).
			Scan(&mode, &version, &askFirst); err != nil {
			t.Fatal(err)
		}
		if mode != "page" || version != 0 || !askFirst {
			t.Fatalf("after the upgrade: change_mode %q version %d ask_first %t, want page 0 true", mode, version, askFirst)
		}
		var org string
		if err := db.QueryRowContext(t.Context(), `SELECT settings->'mcp'->>'acts_mode' FROM tenants WHERE slug = 't-mcp-change'`).Scan(&org); err != nil {
			t.Fatal(err)
		}
		if org != "ask_all" {
			t.Fatalf("the organization's choice became %q", org)
		}
		if _, err := db.ExecContext(t.Context(), `UPDATE mcp_oauth_grants SET change_mode = 'other'`); err == nil {
			t.Fatal("an unknown change mode was stored")
		}
		for _, q := range []string{
			`UPDATE mcp_oauth_grants SET change_mode = NULL`,
			`UPDATE mcp_oauth_grants SET change_mode_version = NULL`,
		} {
			if _, err := db.ExecContext(t.Context(), q); err == nil {
				t.Fatalf("stored: %s", q)
			}
		}
		testdb.Migrate(t, db, dir, check, check, true)
		testdb.Migrate(t, db, dir, v, v, true)
		if _, err := db.ExecContext(t.Context(), `SELECT change_mode FROM mcp_oauth_grants`); err == nil {
			t.Fatal("the column is still there after down")
		}
	}
}
