package integration

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// The built-in Member and Viewer roles lose the leaked accounts; owners,
// administrators and the roles an organization made itself keep what they had.
func TestMigrationLeakedAccountsRoles(t *testing.T) {
	const dir = "../../migrations"
	v := testdb.MigrationVersion(t, dir, "leaked_accounts_built_in_roles")
	db := testdb.PrivateDatabase(t, "migleak", dir)
	testdb.Migrate(t, db, dir, v, v, true)
	const (
		tenant = "a1111111-1111-4111-8111-111111111111"
		custom = "e1111111-1111-4111-8111-111111111111"
		read   = "findings:credentials:read"
		reveal = "findings:credentials:reveal"
	)
	for _, q := range []string{
		`INSERT INTO tenants (id, name, slug) VALUES ('` + tenant + `', 'a', 'mig-leak-a')`,
		`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level) VALUES ('` + custom + `', '` + tenant + `', 'leaks', 'Leaks', 20)`,
		`INSERT INTO role_permissions (role_id, permission_id) VALUES ('` + custom + `', '` + read + `'), ('` + custom + `', '` + reveal + `')`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	holds := func(role, perm string) bool {
		t.Helper()
		var n int
		if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM role_permissions WHERE role_id = $1 AND permission_id = $2`, role, perm).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	const builtIn = "00000000-0000-0000-0000-00000000000"
	check := func(when string, memberReads bool) {
		t.Helper()
		for role, want := range map[string]bool{builtIn + "1": true, builtIn + "2": true, custom: true,
			builtIn + "3": memberReads, builtIn + "4": memberReads} {
			if holds(role, read) != want {
				t.Errorf("%s: role %s holds %s = %v, want %v", when, role, read, !want, want)
			}
		}
		for role, want := range map[string]bool{builtIn + "1": true, builtIn + "2": true, custom: true,
			builtIn + "3": false, builtIn + "4": false} {
			if holds(role, reveal) != want {
				t.Errorf("%s: role %s holds %s = %v, want %v", when, role, reveal, !want, want)
			}
		}
	}
	check("before", true)
	for range 2 {
		testdb.Migrate(t, db, dir, v, v, false)
		check("up", false)
		testdb.Migrate(t, db, dir, v, v, true)
		check("down", true)
	}
}
