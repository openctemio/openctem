package postgres

// The renamed AI permissions against the database: the rows keep the old names,
// the server reads and answers with the new ones, and rows that a later release
// converts to the new names are read the same way.

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/mfa"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

var renamedAIDB = [][2]string{
	{"ai_triage:trigger", "ai:work:assign"},
	{"ai_work:take", "ai:work:assign_own"},
	{"ai_triage:read", "ai:runs:read"},
	{"ai_knowledge:read", "ai:knowledge:read"},
	{"ai_knowledge:manage", "ai:knowledge:manage"},
	{"ai_settings:read", "ai:settings:read"},
	{"ai_settings:limit", "ai:settings:limit"},
	{"ai_access:manage", "ai:access:manage"},
	{"ai_connections:manage", "ai:connections:manage"},
}

func renamedSide(i int) []string {
	out := make([]string, len(renamedAIDB))
	for n, p := range renamedAIDB {
		out[n] = p[i]
	}
	slices.Sort(out)
	return out
}

type renamedFixture struct {
	t      *testing.T
	db     *DB
	repo   *RoleRepository
	tenant shared.ID
	user   shared.ID
	tid    role.ID
	uid    role.ID
}

func newRenamedFixture(t *testing.T) *renamedFixture {
	t.Helper()
	db := openRoleRaceDB(t)
	ctx := context.Background()
	f := &renamedFixture{t: t, db: db, repo: NewRoleRepository(db), tenant: seedTenant(ctx, t, db), user: seedUser(ctx, t, db)}
	f.tid, _ = role.ParseID(f.tenant.String())
	f.uid, _ = role.ParseID(f.user.String())
	f.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'viewer')`, f.user.String(), f.tenant.String())
	f.exec(`DELETE FROM user_roles WHERE user_id = $1`, f.user.String())
	return f
}

func (f *renamedFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(context.Background(), q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

// custom creates a custom role with perms through the repository and gives it
// to the fixture's person.
func (f *renamedFixture) custom(perms ...string) *role.Role {
	f.t.Helper()
	id := role.NewID()
	r := role.Reconstruct(id, &f.tid, "r-"+id.String(), "R "+id.String(), "", false, 10, false, perms, time.Now(), time.Now(), nil)
	if err := f.repo.Create(context.Background(), r); err != nil {
		f.t.Fatal(err)
	}
	f.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, f.user.String(), f.tenant.String(), id.String())
	return r
}

func (f *renamedFixture) rows(r *role.Role) []string {
	f.t.Helper()
	rows, err := f.db.QueryContext(context.Background(), `SELECT permission_id FROM role_permissions WHERE role_id = $1 ORDER BY 1`, r.ID().String())
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *renamedFixture) held() []string {
	f.t.Helper()
	got, err := f.repo.GetUserPermissions(context.Background(), f.tid, f.uid)
	if err != nil {
		f.t.Fatal(err)
	}
	slices.Sort(got)
	return got
}

// converted adds the permission rows a later release adds, under the new names,
// and removes them when the test ends.
func (f *renamedFixture) converted() {
	f.t.Helper()
	for _, p := range renamedAIDB {
		res, err := f.db.ExecContext(context.Background(), `
			INSERT INTO permissions (id, module_id, name, description, is_active)
			SELECT $2, module_id, name, description, is_active FROM permissions WHERE id = $1
			ON CONFLICT (id) DO NOTHING`, p[0], p[1])
		if err != nil {
			f.t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n == 1 {
			id := p[1]
			f.t.Cleanup(func() { _, _ = f.db.ExecContext(context.Background(), `DELETE FROM permissions WHERE id = $1`, id) })
		}
	}
}

// Written by either name, the row holds the old one and is read as the new one.
func TestRenamedAI_Repository_DB(t *testing.T) {
	for side, label := range []string{"old names", "new names"} {
		t.Run(label, func(t *testing.T) {
			f := newRenamedFixture(t)
			ctx := context.Background()
			r := f.custom(renamedSide(side)...)
			if got := f.rows(r); !slices.Equal(got, renamedSide(0)) {
				t.Errorf("rows = %v", got)
			}
			if got := f.held(); !slices.Equal(got, renamedSide(1)) {
				t.Errorf("held = %v", got)
			}
			got, err := f.repo.GetByID(ctx, f.tid, r.ID())
			if err != nil {
				t.Fatal(err)
			}
			perms := got.Permissions()
			slices.Sort(perms)
			if !slices.Equal(perms, renamedSide(1)) {
				t.Errorf("role = %v", perms)
			}
			list := mustList(ctx, t, f.repo, f.tid)
			i := slices.IndexFunc(list, func(x *role.Role) bool { return x.ID() == r.ID() })
			if i < 0 || list[i].PermissionCount() != len(renamedAIDB) || !list[i].HasPermission("ai:runs:read") {
				t.Errorf("listed role")
			}
		})
	}
}

// Rows converted by a later release are read, granted and removed.
func TestRenamedAI_ConvertedData_DB(t *testing.T) {
	f := newRenamedFixture(t)
	f.converted()
	ctx := context.Background()
	r := f.custom()
	// Mixed: every new name, and two of them also under the old one.
	for _, p := range renamedAIDB {
		f.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)`, r.ID().String(), p[1])
	}
	f.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, 'ai_triage:read'), ($1, 'ai_triage:trigger')`, r.ID().String())
	if got := f.held(); !slices.Equal(got, renamedSide(1)) {
		t.Errorf("held = %v", got)
	}
	got, err := f.repo.GetByID(ctx, f.tid, r.ID())
	if err != nil {
		t.Fatal(err)
	}
	if got.PermissionCount() != len(renamedAIDB) {
		t.Errorf("the role counts %d permissions: %v", got.PermissionCount(), got.Permissions())
	}
	// Removing a right removes both rows, and it does not come back.
	if err := got.RemovePermission("ai:runs:read"); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	for _, p := range f.rows(r) {
		if p == "ai_triage:read" || p == "ai:runs:read" {
			t.Errorf("row %s is left", p)
		}
	}
	if slices.Contains(f.held(), "ai:runs:read") {
		t.Errorf("still held")
	}
	// Granting it again works on converted data.
	if err := got.AddPermission("ai:runs:read"); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.held(), "ai:runs:read") {
		t.Errorf("not held after granting it")
	}

	perms := NewPermissionRepository(f.db)
	all, err := perms.ListPermissions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	modules, err := perms.ListModulesWithPermissions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var listed, inModules []string
	for _, p := range all {
		listed = append(listed, p.ID)
	}
	for _, m := range modules {
		for _, p := range m.Permissions {
			inModules = append(inModules, p.ID)
		}
	}
	for _, p := range renamedAIDB {
		for name, list := range map[string][]string{"catalog": listed, "modules": inModules} {
			n := 0
			for _, id := range list {
				if id == p[1] {
					n++
				}
				if id == p[0] {
					t.Errorf("%s names %s", name, p[0])
				}
			}
			if n != 1 {
				t.Errorf("%s lists %s %d times", name, p[1], n)
			}
		}
	}
}

// The catalog knows a permission by either name and answers with the new one.
func TestRenamedAI_Catalog_DB(t *testing.T) {
	f := newRenamedFixture(t)
	ctx := context.Background()
	perms := NewPermissionRepository(f.db)
	for _, p := range renamedAIDB {
		for _, name := range p {
			got, err := perms.GetByID(ctx, name)
			if err != nil || got.ID != p[1] {
				t.Errorf("GetByID(%s) = %+v, %v", name, got, err)
			}
			if ok, err := perms.Exists(ctx, name); err != nil || !ok {
				t.Errorf("Exists(%s) = %v, %v", name, ok, err)
			}
		}
		if ok, bad, err := perms.ValidatePermissions(ctx, []string{p[0], p[1]}); err != nil || !ok {
			t.Errorf("validate %v: %v %v %v", p, ok, bad, err)
		}
	}
	ok, bad, err := perms.ValidatePermissions(ctx, []string{"ai_triage:read", "ai:nope:read"})
	if err != nil || ok || !slices.Equal(bad, []string{"ai:nope:read"}) {
		t.Errorf("unknown: %v %v %v", ok, bad, err)
	}
}

// Another organization reads and changes nothing, whichever name is used.
func TestRenamedAI_TenantIsolation_DB(t *testing.T) {
	a, b := newRenamedFixture(t), newRenamedFixture(t)
	a.converted()
	ctx := context.Background()
	r := a.custom("ai:access:manage", "ai_settings:limit")
	for _, who := range []role.ID{a.uid, b.uid} {
		got, err := a.repo.GetUserPermissions(ctx, b.tid, who)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(got, "ai:access:manage") || slices.Contains(got, "ai:settings:limit") {
			t.Errorf("another organization holds %v", got)
		}
	}
	if _, err := a.repo.GetByID(ctx, b.tid, r.ID()); err == nil {
		t.Errorf("another organization reads the role")
	}
	mfa := NewMFAAccessRepository(a.db)
	people, err := mfa.People(ctx, b.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range people {
		if p.UserID == a.user {
			t.Errorf("another organization lists the person")
		}
	}
}

// The holders of "choose who can use AI" are above the member role under either
// name, and those who may give findings to AI are counted under either name.
func TestRenamedAI_SQLNamesBothSpellings_DB(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"ai_triage:trigger", "ai:work:assign"} {
		f := newRenamedFixture(t)
		f.converted()
		r := f.custom()
		f.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)`, r.ID().String(), name)
		givers, err := NewAIAccessRepository(f.db).List(ctx, f.tenant, aiaccess.Filter{Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		if givers.Missing != 1 {
			t.Errorf("%s: %d people may give findings to AI and are not on the list, want 1", name, givers.Missing)
		}
	}
	for _, name := range []string{"ai_access:manage", "ai:access:manage"} {
		f := newRenamedFixture(t)
		f.converted()
		r := f.custom()
		f.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)`, r.ID().String(), name)
		people, err := NewMFAAccessRepository(f.db).People(ctx, f.tenant)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(people, func(p mfa.Person) bool { return p.UserID == f.user })
		if i < 0 || !people[i].AboveMember {
			t.Errorf("%s: the holder is not above the member role: %+v", name, people)
		}
	}
}

// An API key stores the old names and carries the new ones.
func TestRenamedAI_APIKeyRows_DB(t *testing.T) {
	f := newRenamedFixture(t)
	ctx := context.Background()
	repo := NewAPIKeyRepository(f.db)
	id := shared.NewID()
	key := apikey.NewAPIKey(id, f.tenant, "k", "hash-"+id.String(), "pre")
	key.SetUserID(&f.user)
	key.SetScopes([]string{"ai:runs:read", "ai_triage:read", "ai:knowledge:read"})
	if err := repo.Create(ctx, key); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := f.db.QueryRowContext(ctx, `SELECT array_to_string(scopes, ',') FROM api_keys WHERE id = $1`, id.String()).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "ai_triage:read,ai_knowledge:read" {
		t.Errorf("stored %q", stored)
	}
	got, err := repo.GetByID(ctx, id, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Scopes(), []string{"ai:runs:read", "ai:knowledge:read"}) {
		t.Errorf("scopes = %v", got.Scopes())
	}
}

// The audit page finds an entry by either name of a permission, whichever one
// the entry was written with.
func TestRenamedAI_AuditSearch_DB(t *testing.T) {
	f := newRenamedFixture(t)
	ctx := context.Background()
	repo := NewAuditRepository(f.db)
	for i, written := range []string{"ai_triage:trigger", "ai:work:assign"} {
		l, err := audit.NewAuditLog(audit.ActionRoleUpdated, audit.ResourceTypeRole, shared.NewID().String(), audit.ResultSuccess)
		if err != nil {
			t.Fatal(err)
		}
		tenant := shared.NewID()
		if i == 0 {
			tenant = f.tenant
		} else {
			tenant = seedTenant(ctx, t, f.db)
		}
		l.WithTenantID(tenant).WithMessage("Role updated").WithMetadata("permissions", []string{written})
		if err := repo.Create(ctx, l); err != nil {
			t.Fatal(err)
		}
		for _, term := range []string{"ai_triage:trigger", "ai:work:assign"} {
			got, err := repo.List(ctx, audit.Filter{TenantID: &tenant, SearchTerm: &term}, pagination.New(1, 10))
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Data) != 1 {
				t.Errorf("written %s, searched %s: %d entries", written, term, len(got.Data))
			}
		}
	}
}

// The migration changes what people read about the nine permissions, never
// their names; it may run again, and down puts the earlier wording back. Asked
// on rows under the old names and on converted rows.
func TestRenamedAI_Wording_DB(t *testing.T) {
	db := openRoleRaceDB(t)
	ctx := context.Background()
	read := func(suffix string) string {
		t.Helper()
		b, err := os.ReadFile("../../../migrations/20261231100000_ai_permission_wording." + suffix + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	wording := func() (ids []string, name string) {
		t.Helper()
		rows, err := tx.QueryContext(ctx, `SELECT id, name FROM permissions WHERE id LIKE 'ai%' ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id, n string
			if err := rows.Scan(&id, &n); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
			if id == "ai_triage:trigger" {
				name = n
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return ids, name
	}
	run := func(suffix, want string) {
		t.Helper()
		before, _ := wording()
		for range 2 {
			if _, err := tx.ExecContext(ctx, read(suffix)); err != nil {
				t.Fatalf("%s: %v", suffix, err)
			}
		}
		after, name := wording()
		if !slices.Equal(before, after) {
			t.Errorf("%s changed the names: %v -> %v", suffix, before, after)
		}
		if name != want {
			t.Errorf("%s: name of ai_triage:trigger = %q, want %q", suffix, name, want)
		}
	}
	run("down", "Trigger AI Triage")
	run("up", "Give findings to AI")
}
