package integration

// Migrations fixer_roles and fixer_roles_validate add two team roles. Nobody
// who is already a member, invited or mapped changes role; going back turns
// the new roles into viewer. Runs on a private database.

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestMigrationFixerRoles_ChangesNobody(t *testing.T) {
	const dir = "../../migrations"
	from := testdb.MigrationVersion(t, dir, "fixer_roles")
	to := testdb.MigrationVersion(t, dir, "fixer_roles_validate")
	db := testdb.PrivateDatabase(t, "migfixer", dir)
	testdb.Migrate(t, db, dir, from, to, true)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const tenant = "a1111111-1111-4111-8111-111111111111"
	users := map[string]string{
		"owner":  "d1111111-1111-4111-8111-111111111111",
		"admin":  "d2222222-2222-4222-8222-222222222222",
		"member": "d3333333-3333-4333-8333-333333333333",
		"viewer": "d4444444-4444-4444-8444-444444444444",
	}
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'a', 'mig-fixer-a')`, tenant)
	for role, id := range users {
		exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, $2)`, id, role+"@migfixer.test")
		exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`, id, tenant, role)
	}
	// role is the member's label, effective role and every role held.
	role := func(id string) (out string) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `
			SELECT m.role || '/' || v.role || '/' || (SELECT string_agg(r.slug, ',' ORDER BY r.slug)
				FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = m.user_id AND ur.tenant_id = m.tenant_id)
			FROM tenant_members m JOIN v_user_effective_role v ON v.user_id = m.user_id AND v.tenant_id = m.tenant_id
			WHERE m.user_id = $1`, id).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	check := func(round string) {
		t.Helper()
		for r, id := range users {
			if got, want := role(id), r+"/"+r+"/"+r; got != want {
				t.Errorf("%s: %s is now %s", round, r, got)
			}
		}
	}
	check("before")
	testdb.Migrate(t, db, dir, from, to, false)
	check("up")

	exec(`UPDATE tenant_members SET role = 'fixer' WHERE user_id = $1`, users["member"])
	if got := role(users["member"]); got != "fixer/fixer/fixer" {
		t.Errorf("member made fixer = %s", got)
	}
	testdb.Migrate(t, db, dir, from, to, true)
	if got := role(users["member"]); got != "viewer/viewer/viewer" {
		t.Errorf("fixer after going back = %s, want viewer only", got)
	}
	testdb.Migrate(t, db, dir, from, to, false)
}
