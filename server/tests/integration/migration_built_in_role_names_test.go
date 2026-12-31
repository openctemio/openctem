package integration

// Migration built_in_role_names changes the name and description of the two
// built-in roles only: an organization's own role with the same name, and who
// holds what, stay. Going back gives the earlier names. Runs on a private
// database.

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestMigrationBuiltInRoleNames_OnlyTheTwoBuiltInRoles(t *testing.T) {
	const dir = "../../migrations"
	version := testdb.MigrationVersion(t, dir, "built_in_role_names")
	db := testdb.PrivateDatabase(t, "migrolenames", dir)
	testdb.Migrate(t, db, dir, version, version, true)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	read := func(q string) (out string) {
		t.Helper()
		if err := db.QueryRowContext(ctx, q).Scan(&out); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return out
	}
	const (
		tenant = "a7777777-7777-4777-8777-777777777777"
		two    = `id IN ('00000000-0000-0000-0000-000000000011', '00000000-0000-0000-0000-000000000012')`
	)
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'own roles', 'mig-role-names')`, tenant)
	exec(`INSERT INTO roles (id, tenant_id, slug, name, description, is_system, hierarchy_level, has_full_data_access)
		VALUES ('b7777777-7777-4777-8777-777777777777', $1, 'fixer', 'Fixer', 'our own', false, 25, false)`, tenant)

	names := func() string {
		t.Helper()
		return read(`SELECT string_agg(name || ': ' || description, ' | ' ORDER BY id) FROM roles WHERE ` + two)
	}
	// rest is every role and right, without the text of the two roles.
	rest := func() string {
		t.Helper()
		return read(`SELECT (SELECT string_agg((to_jsonb(r) - 'updated_at' ||
				CASE WHEN ` + two + ` THEN '{"name": "", "description": ""}'::jsonb ELSE '{}'::jsonb END)::text, ',' ORDER BY id) FROM roles r) ||
			(SELECT string_agg(role_id || permission_id, ',' ORDER BY role_id, permission_id) FROM role_permissions)`)
	}
	oldNames, before := names(), rest()

	testdb.Migrate(t, db, dir, version, version, false)
	const want = "Remediator: Remediates the findings of their team and those assigned to them; never closes, verifies or re-scores" +
		" | Remediation lead: A remediator who also assigns findings and plans remediation tasks"
	if got := names(); got != want {
		t.Errorf("after the migration:\n%s\nwant\n%s", got, want)
	}
	if rest() != before {
		t.Error("something else than the text of the two built-in roles changed")
	}

	testdb.Migrate(t, db, dir, version, version, true)
	if got := names(); got != oldNames || rest() != before {
		t.Errorf("after going back:\n%s\nwant\n%s", got, oldNames)
	}
}
