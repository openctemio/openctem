package integration

// Migrations fixer_roles and fixer_roles_validate add two team roles. Nobody
// who is already a member, invited or mapped changes role; going back turns
// the new roles into viewer. Runs on a private database.

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	roledom "github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/logger"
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

// An organization may already have its own roles called fixer and fix_lead.
// The migration leaves them, their permissions and their holders alone; the
// role list shows both kinds, told apart by id and is_system; the own role
// stays editable; its holders do not become built-in fixers.
func TestMigrationFixerRoles_KeepsCustomRolesOfTheSameName(t *testing.T) {
	const dir = "../../migrations"
	from := testdb.MigrationVersion(t, dir, "fixer_roles")
	to := testdb.MigrationVersion(t, dir, "fixer_roles_validate")
	db := testdb.PrivateDatabase(t, "migfixerown", dir)
	testdb.Migrate(t, db, dir, from, to, true)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const (
		tenant = "a2222222-2222-4222-8222-222222222222"
		owner  = "d5555555-5555-4555-8555-555555555555"
		holder = "d6666666-6666-4666-8666-666666666666"
	)
	own := map[string]string{ // slug -> id
		"fixer":    "b1111111-1111-4111-8111-111111111111",
		"fix_lead": "b2222222-2222-4222-8222-222222222222",
	}
	names := map[string]string{"fixer": "Fixer", "fix_lead": "Fix lead"} // the names this migration gave the built-in roles
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'own roles', 'mig-fixer-own')`, tenant)
	for id, role := range map[string]string{owner: "owner", holder: "viewer"} {
		exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, $2)`, id, role+"@migfixerown.test")
		exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`, id, tenant, role)
	}
	for slug, id := range own {
		exec(`INSERT INTO roles (id, tenant_id, slug, name, description, is_system, hierarchy_level, has_full_data_access)
			VALUES ($1, $2, $3, $4, 'our own', false, 25, false)`, id, tenant, slug, names[slug])
		exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, 'findings:read'), ($1, 'findings:status')`, id)
		exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, holder, tenant, id)
	}
	// state is what the holder is and may do, and the own roles as stored.
	state := func() (out string) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `
			SELECT m.role || '/' || v.role || '/' ||
				(SELECT string_agg(r.id || ' ' || r.slug || ' ' || r.name || ' ' || rp.permission_id, ',' ORDER BY r.slug, r.id, rp.permission_id)
				 FROM user_roles ur JOIN roles r ON r.id = ur.role_id JOIN role_permissions rp ON rp.role_id = r.id
				 WHERE ur.user_id = m.user_id AND ur.tenant_id = m.tenant_id AND r.tenant_id = m.tenant_id)
			FROM tenant_members m JOIN v_user_effective_role v ON v.user_id = m.user_id AND v.tenant_id = m.tenant_id
			WHERE m.user_id = $1`, holder).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := state()
	testdb.Migrate(t, db, dir, from, to, false)
	if got := state(); got != before {
		t.Errorf("holder and own roles after the migration:\n%s\nwant\n%s", got, before)
	}

	pg := &postgres.DB{DB: db}
	repo := postgres.NewRoleRepository(pg)
	tid, _ := roledom.ParseID(tenant)
	list, err := repo.ListForTenant(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, r := range list {
		if own[r.Slug()] == "" {
			continue
		}
		switch isOwn := r.ID().String() == own[r.Slug()]; {
		case isOwn && !r.IsSystem() && !roledom.IsSystemRoleID(r.ID()) && r.TenantID() != nil:
			seen["own "+r.Slug()]++
		case !isOwn && r.IsSystem() && roledom.IsSystemRoleID(r.ID()) && r.TenantID() == nil:
			seen["built-in "+r.Slug()]++
		default:
			t.Errorf("role %s %s: is_system %v, organization %v", r.ID(), r.Slug(), r.IsSystem(), r.TenantID())
		}
	}
	for _, want := range []string{"own fixer", "own fix_lead", "built-in fixer", "built-in fix_lead"} {
		if seen[want] != 1 {
			t.Errorf("role list has %s %d times, want once", want, seen[want])
		}
	}

	// The own role is still the organization's to edit.
	svc := accesscontrol.NewRoleService(repo, postgres.NewPermissionRepository(pg), logger.NewNop())
	name := "Our fixers"
	if _, err := svc.UpdateRole(ctx, tenant, own["fixer"], accesscontrol.UpdateRoleInput{
		Name: &name, Permissions: []string{"findings:read"},
	}, auditapp.AuditContext{TenantID: tenant, ActorID: owner}); err != nil {
		t.Errorf("edit the own role: %v", err)
	}

	// A member made a built-in fixer holds that one, not the own role.
	exec(`UPDATE tenant_members SET role = 'fixer' WHERE user_id = $1`, holder)
	var effective string
	var builtIn int
	if err := db.QueryRowContext(ctx, `SELECT v.role, (SELECT count(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id
			WHERE ur.user_id = v.user_id AND r.slug = 'fixer' AND r.is_system)
		FROM v_user_effective_role v WHERE v.user_id = $1`, holder).Scan(&effective, &builtIn); err != nil {
		t.Fatal(err)
	}
	if effective != "fixer" || builtIn != 1 {
		t.Errorf("made a fixer: effective %s, built-in role held %d times", effective, builtIn)
	}

	// Going back removes the built-in roles only.
	testdb.Migrate(t, db, dir, from, to, true)
	var left int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM roles r JOIN user_roles ur ON ur.role_id = r.id
		WHERE r.tenant_id = $1 AND ur.user_id = $2`, tenant, holder).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 2 {
		t.Errorf("own roles still held after going back = %d, want 2", left)
	}
	testdb.Migrate(t, db, dir, from, to, false)
}
