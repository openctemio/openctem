package postgres

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Who can use AI (docs/specs/ai-access-list.md): one organization with a few
// people and groups, and another one beside it.
type aiAccessFixture struct {
	t             *testing.T
	db            *sql.DB
	repo          *AIAccessRepository
	tenant, other shared.ID
}

func newAIAccessFixture(t *testing.T) *aiAccessFixture {
	t.Helper()
	db := openSensorDB(t)
	ctx := context.Background()
	return &aiAccessFixture{
		t: t, db: db, repo: NewAIAccessRepository(&DB{DB: db}),
		tenant: seedTestTenant(ctx, t, db), other: seedTestTenant(ctx, t, db),
	}
}

func (f *aiAccessFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(context.Background(), q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

// person is a member with the built-in member role.
func (f *aiAccessFixture) person(tenant shared.ID, name string) shared.ID {
	f.t.Helper()
	id := shared.NewID()
	f.exec(`INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@example.com', $2)`, id.String(), name)
	f.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, id.String(), tenant.String())
	f.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		id.String(), tenant.String(), role.MemberRoleID.String())
	f.t.Cleanup(func() { _, _ = f.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, id.String()) })
	return id
}

func (f *aiAccessFixture) group(tenant shared.ID, name string, members ...shared.ID) shared.ID {
	f.t.Helper()
	id := shared.NewID()
	f.exec(`INSERT INTO groups (id, tenant_id, name, slug, group_type) VALUES ($1::uuid, $2, $3, $1::text, 'team')`,
		id.String(), tenant.String(), name)
	for _, m := range members {
		f.exec(`INSERT INTO group_members (group_id, user_id, role) VALUES ($1, $2, 'member')`, id.String(), m.String())
	}
	return id
}

func (f *aiAccessFixture) set(level aiaccess.Level, who ...aiaccess.Subject) {
	f.t.Helper()
	if _, err := f.repo.Set(context.Background(), f.tenant, nil, level, who); err != nil {
		f.t.Fatalf("set %q: %v", level, err)
	}
}

func (f *aiAccessFixture) want(who shared.ID, level aiaccess.Level, why string) {
	f.t.Helper()
	got, err := f.repo.LevelOf(context.Background(), f.tenant, who)
	if err != nil || got.Level != level {
		f.t.Errorf("%s: level %q (%v), want %q", why, got.Level, err, level)
	}
}

func (f *aiAccessFixture) ids(q string) []shared.ID {
	f.t.Helper()
	rows, err := f.db.QueryContext(context.Background(), q, f.tenant.String())
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, shared.MustIDFromString(s))
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return out
}

func TestAIAccess_Ways_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	an, binh := f.person(f.tenant, "An"), f.person(f.tenant, "Binh")
	security, web := f.group(f.tenant, "Security", an), f.group(f.tenant, "Web", an)

	f.want(an, aiaccess.None, "nobody by default")
	f.set(aiaccess.Use, aiaccess.Person(an), aiaccess.Group(security))
	f.set(aiaccess.Work, aiaccess.Group(web))
	f.want(an, aiaccess.Work, "the highest of three ways counts")
	f.want(binh, aiaccess.None, "somebody else")

	f.exec(`UPDATE groups SET is_active = false WHERE id = $1`, web.String())
	f.want(an, aiaccess.Use, "a group switched off gives nothing")
	f.set(aiaccess.None, aiaccess.Person(an))
	f.want(an, aiaccess.Use, "own one removed, the group is left")
	f.exec(`UPDATE group_members SET expires_at = now() - interval '1 minute' WHERE group_id = $1`, security.String())
	f.want(an, aiaccess.None, "membership of the group is over")

	f.set(aiaccess.Work, aiaccess.Person(binh))
	f.set(aiaccess.Use, aiaccess.Person(binh))
	f.want(binh, aiaccess.Use, "the later choice replaces the first")

	// The account, the membership and the organization count too.
	f.exec(`UPDATE tenant_members SET expires_at = now() - interval '1 minute' WHERE user_id = $1`, binh.String())
	f.want(binh, aiaccess.None, "membership of the organization is over")
	f.exec(`UPDATE tenant_members SET expires_at = NULL, status = 'suspended' WHERE user_id = $1`, binh.String())
	f.want(binh, aiaccess.None, "suspended")
	f.exec(`UPDATE tenant_members SET status = 'active' WHERE user_id = $1`, binh.String())
	f.want(binh, aiaccess.Use, "active again")
	if got, err := f.repo.LevelOf(context.Background(), f.other, binh); err != nil || got.Level != aiaccess.None {
		t.Errorf("another organization: %q %v", got.Level, err)
	}
	f.exec(`UPDATE users SET kind = 'service', service_tenant_id = $2 WHERE id = $1`, binh.String(), f.tenant.String())
	f.want(binh, aiaccess.None, "a service account never holds one")
}

// Every other list and change of roles leaves the AI role alone, and the AI role
// alone makes nobody a member who may act.
func TestAIAccess_BesideTheOtherRoles_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	ctx := context.Background()
	an := f.person(f.tenant, "An")
	team := f.group(f.tenant, "Security", an)
	f.set(aiaccess.Use, aiaccess.Person(an), aiaccess.Group(team))
	pdb := &DB{DB: f.db}
	roles, scope, bindings := NewRoleRepository(pdb), NewDataScopeRepository(pdb), NewGroupRoleBindingRepository(pdb)
	tid, uid := role.MustParseID(f.tenant.String()), role.MustParseID(an.String())

	var id string
	if err := f.db.QueryRowContext(ctx, `SELECT id FROM roles WHERE tenant_id = $1 AND ai_level = 'use'`, f.tenant.String()).Scan(&id); err != nil {
		t.Fatal(err)
	}
	all, err := roles.ListForTenant(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	held, err := roles.GetUserRoles(ctx, tid, uid)
	if err != nil {
		t.Fatal(err)
	}
	for name, l := range map[string][]*role.Role{"role list": all, "roles of the person": held} {
		if len(l) == 0 {
			t.Errorf("the %s is empty", name)
		}
		for _, r := range l {
			if r.ID().String() == id {
				t.Errorf("the %s names the AI role", name)
			}
		}
	}
	if r, err := roles.GetByID(ctx, tid, role.MustParseID(id)); err != nil || !r.IsAIAccess() {
		t.Errorf("read by its id it must say what it is, so that every change by hand refuses it: %v", err)
	}
	if l, err := bindings.ListGroupRoles(ctx, f.tenant, team); err != nil || len(l) != 0 {
		t.Errorf("roles of the group: %v %v, want none", l, err)
	}
	if l, err := bindings.ListUserTeamGrants(ctx, f.tenant, an); err != nil || len(l) != 0 {
		t.Errorf("roles through groups: %v %v, want none", l, err)
	}

	if err := roles.SetUserRoles(ctx, tid, uid, []role.ID{role.ViewerRoleID}, nil); err != nil {
		t.Fatal(err)
	}
	f.want(an, aiaccess.Use, "other roles replaced")
	if err := roles.SetUserRoles(ctx, tid, uid, nil, nil); err != nil {
		t.Fatal(err)
	}
	if may, err := scope.MayActNow(ctx, f.tenant, an); err != nil || may {
		t.Errorf("a person with nothing but an AI role may act: %v %v", may, err)
	}
	f.want(an, aiaccess.None, "nothing but an AI role")
}

// A service account counts by the person accountable for it, and only while that
// person may act and use AI in the account's own organization.
func TestAIAccess_ServiceAccountCountsByItsOwner_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	ctx := context.Background()
	account := func(tenant shared.ID, owner any) shared.ID {
		id := shared.NewID()
		f.exec(`INSERT INTO users (id, email, name, kind, service_tenant_id, service_owner_id)
			VALUES ($1::uuid, 'svc-' || $1::text || '@service-accounts.invalid', 'robot', 'service', $2, $3)`, id.String(), tenant.String(), owner)
		f.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'viewer')`, id.String(), tenant.String())
		t.Cleanup(func() { _, _ = f.db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id.String()) })
		return id
	}
	an := f.person(f.tenant, "An")
	robot := account(f.tenant, an.String())
	members := func(set string) {
		f.exec(`UPDATE tenant_members SET `+set+` WHERE user_id = $1 AND tenant_id = $2`, an.String(), f.tenant.String())
	}

	f.want(robot, aiaccess.None, "owner without a role")
	if h, err := f.repo.LevelOf(ctx, f.tenant, robot); err != nil || !h.ByOwner {
		t.Errorf("not named a service account: %+v %v", h, err)
	}
	if h, err := f.repo.LevelOf(ctx, f.tenant, an); err != nil || h.ByOwner {
		t.Errorf("a person named a service account: %+v %v", h, err)
	}
	f.set(aiaccess.Use, aiaccess.Person(an))
	f.want(robot, aiaccess.Use, "owner on the list")
	f.want(account(f.tenant, nil), aiaccess.None, "nobody is accountable")
	f.want(account(f.tenant, robot.String()), aiaccess.None, "owned by another service account")

	// Every way the owner stops, read again on each call.
	members(`status = 'suspended'`)
	f.want(robot, aiaccess.None, "owner suspended")
	members(`status = 'active', expires_at = now() - interval '1 minute'`)
	f.want(robot, aiaccess.None, "membership of the owner ended by its date")
	members(`expires_at = NULL`)
	f.want(robot, aiaccess.Use, "owner back")
	f.exec(`UPDATE users SET status = 'suspended' WHERE id = $1`, an.String())
	f.want(robot, aiaccess.None, "account of the owner suspended")
	f.exec(`UPDATE users SET status = 'active' WHERE id = $1`, an.String())
	f.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, robot.String())
	f.want(robot, aiaccess.None, "the service account itself is suspended")
	f.exec(`UPDATE tenant_members SET status = 'active' WHERE user_id = $1`, robot.String())

	// It is no holder: the page counts and offers the person alone.
	page, err := f.repo.List(ctx, f.tenant, aiaccess.Filter{Limit: 50})
	if err != nil || page.Total != 1 || page.People != 1 || page.Entries[0].Subject.ID != an {
		t.Errorf("the list: %+v %v, want the person alone", page, err)
	}
	found, _, err := f.repo.Candidates(ctx, f.tenant, "robot", 50)
	if err != nil || len(found) != 0 {
		t.Errorf("a service account can be chosen: %+v %v", found, err)
	}

	// The same person in the other organization, where they are not on the list.
	f.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, an.String(), f.other.String())
	there := account(f.other, an.String())
	for name, who := range map[string]shared.ID{"account there": there, "account of this one": robot} {
		if h, err := f.repo.LevelOf(ctx, f.other, who); err != nil || h.Level != aiaccess.None {
			t.Errorf("%s asked in the other organization: %+v %v", name, h, err)
		}
	}
	f.want(there, aiaccess.None, "an account of the other organization")
	// Now a member of the other organization only.
	f.exec(`DELETE FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`, an.String(), f.tenant.String())
	f.want(robot, aiaccess.None, "owner removed: the account still names them")

	binh := f.person(f.tenant, "Binh")
	f.set(aiaccess.Work, aiaccess.Person(binh))
	aiAgent := account(f.tenant, binh.String())
	f.exec(`DELETE FROM user_roles WHERE user_id = $1`, aiAgent.String()) // an AI agent starts without a role
	f.want(aiAgent, aiaccess.Work, "the level is the owner's")
	f.exec(`INSERT INTO ai_agents (user_id, tenant_id, attest_due_at) VALUES ($1, $2, now() + interval '1 day')`, aiAgent.String(), f.tenant.String())
	f.want(aiAgent, aiaccess.None, "the account of an AI agent")
}

// All or none, and never across organizations.
func TestAIAccess_Set_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	ctx := context.Background()
	an, stranger, service := f.person(f.tenant, "An"), f.person(f.other, "Stranger"), f.person(f.tenant, "robot")
	f.exec(`UPDATE users SET kind = 'service', service_tenant_id = $2 WHERE id = $1`, service.String(), f.tenant.String())
	for name, bad := range map[string]aiaccess.Subject{
		"person of another organization": aiaccess.Person(stranger),
		"group of another organization":  aiaccess.Group(f.group(f.other, "Theirs")),
		"service account":                aiaccess.Person(service),
		"nobody":                         aiaccess.Person(shared.NewID()),
	} {
		if _, err := f.repo.Set(ctx, f.tenant, nil, aiaccess.Use, []aiaccess.Subject{aiaccess.Person(an), bad}); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("%s: %v, want not found", name, err)
		}
		f.want(an, aiaccess.None, name+": nothing is written")
	}

	f.makeAdmin(an) // changes their own entry
	for _, step := range []struct {
		why     string
		level   aiaccess.Level
		changed int
		before  aiaccess.Level
	}{
		{"first", aiaccess.Use, 1, aiaccess.None},
		{"the same again", aiaccess.Use, 0, ""},
		{"raised", aiaccess.Work, 1, aiaccess.Use},
	} {
		got, err := f.repo.Set(ctx, f.tenant, &an, step.level, []aiaccess.Subject{aiaccess.Person(an)})
		if err != nil || len(got) != step.changed || (step.changed > 0 && got[0].Before != step.before) {
			t.Errorf("%s: %+v %v", step.why, got, err)
		}
	}
	f.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, an.String())
	got, err := f.repo.Set(ctx, f.tenant, nil, aiaccess.None, []aiaccess.Subject{aiaccess.Person(an)})
	if err != nil || len(got) != 1 {
		t.Errorf("a suspended person can be taken off: %+v %v", got, err)
	}
}

// 0, two and 860 rows: groups first, then people by name, 50 a page, search and
// filters, and the other ways of a person who has several.
func TestAIAccess_List_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	ctx := context.Background()
	page, err := f.repo.List(ctx, f.tenant, aiaccess.Filter{Limit: 50})
	if err != nil || page.Total != 0 || len(page.Entries) != 0 || page.People != 0 {
		t.Fatalf("empty: %+v %v", page, err)
	}

	an := f.person(f.tenant, "An Example")
	team := f.group(f.tenant, "Security team", an)
	f.set(aiaccess.Use, aiaccess.Person(an))
	f.set(aiaccess.Work, aiaccess.Group(team))
	page, err = f.repo.List(ctx, f.tenant, aiaccess.Filter{Limit: 50})
	if err != nil || page.Total != 2 || page.People != 1 || len(page.Entries) != 2 {
		t.Fatalf("two: %+v %v", page, err)
	}
	if g := page.Entries[0]; g.Subject != aiaccess.Group(team) || g.Level != aiaccess.Work || g.Members != 1 {
		t.Errorf("group first: %+v", g)
	}
	if p := page.Entries[1]; p.Subject != aiaccess.Person(an) || p.Level != aiaccess.Use ||
		len(p.Through) != 1 || p.Through[0].Name != "Security team" || p.Through[0].Level != aiaccess.Work {
		t.Errorf("person with the way through the group: %+v", p)
	}

	f.exec(`WITH u AS (INSERT INTO users (id, email, name)
			SELECT gen_random_uuid(), 'p' || g || '-' || $1::text || '@example.com', 'Person ' || lpad(g::text, 4, '0')
			FROM generate_series(1, 800) g RETURNING id)
		INSERT INTO tenant_members (user_id, tenant_id, role) SELECT id, $1::uuid, 'member' FROM u`, f.tenant.String())
	t.Cleanup(func() {
		_, _ = f.db.ExecContext(context.Background(), `DELETE FROM users WHERE email LIKE '%-' || $1::text || '@example.com'`, f.tenant.String())
	})
	f.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) SELECT user_id, tenant_id, $2::uuid FROM tenant_members WHERE tenant_id = $1 ON CONFLICT DO NOTHING`,
		f.tenant.String(), role.MemberRoleID.String())
	f.exec(`INSERT INTO groups (id, tenant_id, name, slug, group_type)
		SELECT gen_random_uuid(), $1::uuid, 'Group ' || g, 'g' || g, 'team' FROM generate_series(1, 58) g`, f.tenant.String())
	var who []aiaccess.Subject
	for _, id := range f.ids(`SELECT m.user_id FROM tenant_members m JOIN users u ON u.id = m.user_id WHERE m.tenant_id = $1 AND u.name LIKE 'Person %'`) {
		who = append(who, aiaccess.Person(id))
	}
	for _, id := range f.ids(`SELECT id FROM groups WHERE tenant_id = $1 AND name LIKE 'Group %'`) {
		who = append(who, aiaccess.Group(id))
	}
	start := time.Now()
	changed, err := f.repo.Set(ctx, f.tenant, nil, aiaccess.Use, who)
	if err != nil || len(changed) != 858 {
		t.Fatalf("858 at once: %d %v", len(changed), err)
	}
	t.Logf("858 at once in %s", time.Since(start))

	start = time.Now()
	page, err = f.repo.List(ctx, f.tenant, aiaccess.Filter{Limit: 50, Offset: 50})
	if err != nil || page.Total != 860 || page.People != 801 || len(page.Entries) != 50 {
		t.Fatalf("second page of 860: total %d people %d rows %d %v", page.Total, page.People, len(page.Entries), err)
	}
	t.Logf("a page of 860 in %s", time.Since(start))
	for name, c := range map[string]struct {
		f    aiaccess.Filter
		want int
	}{
		"search a name":  {aiaccess.Filter{Search: "person 0007", Limit: 50}, 1},
		"words, no mask": {aiaccess.Filter{Search: "%", Limit: 50}, 0},
		"groups":         {aiaccess.Filter{Kind: aiaccess.KindGroup, Limit: 50}, 59},
		"people":         {aiaccess.Filter{Kind: aiaccess.KindPerson, Limit: 50}, 801},
		"take work":      {aiaccess.Filter{Level: aiaccess.Work, Limit: 50}, 1},
	} {
		p, err := f.repo.List(ctx, f.tenant, c.f)
		if err != nil || p.Total != c.want {
			t.Errorf("%s: %d %v, want %d", name, p.Total, err, c.want)
		}
	}
	all, err := f.repo.Matching(ctx, f.tenant, aiaccess.Filter{Kind: aiaccess.KindPerson})
	if err != nil || len(all) != 801 {
		t.Errorf("everything the search finds: %d %v", len(all), err)
	}
	if p, err := f.repo.List(ctx, f.other, aiaccess.Filter{Limit: 50}); err != nil || p.Total != 0 {
		t.Errorf("another organization: %+v %v", p, err)
	}
}

// question stores one question to the AI by the person, asked that many days ago.
func (f *aiAccessFixture) question(tenant, person shared.ID, status string, days int) {
	f.t.Helper()
	asset, finding, run := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1::uuid, $2, 'host-' || $1::text || '.example.com', 'domain')`, asset, tenant.String())
	f.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint)
		VALUES ($1::uuid, $2, $3, 'dast', 'tool', 'm', 'high', 'fp-' || $1::text)`, finding, tenant.String(), asset)
	f.exec(`INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, status, requested_by, requested_at)
		VALUES ($1, $2, $3, 'manual', $4, $5, now() - make_interval(days => $6))`, run, tenant.String(), finding, status, person.String(), days)
	f.exec(`INSERT INTO ai_triage_waiters (run_id, tenant_id, user_id, lane) VALUES ($1, $2, $3, 1)`, run, tenant.String(), person.String())
}

// Taken off the list, a person or a group: the waiting questions of whoever has no
// other way to AI are to be taken back, nobody else's.
func TestAIAccess_WithoutAI_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	ctx := context.Background()
	alone, both, listed, done := f.person(f.tenant, "Alone"), f.person(f.tenant, "Both"), f.person(f.tenant, "Listed"), f.person(f.tenant, "Done")
	team := f.group(f.tenant, "Team", alone, both, done)
	stranger := f.person(f.other, "Stranger")
	f.set(aiaccess.Use, aiaccess.Person(both), aiaccess.Person(listed))
	for _, p := range []shared.ID{alone, both, listed} {
		f.question(f.tenant, p, "pending", 0)
	}
	f.question(f.tenant, done, "completed", 0)
	f.question(f.other, stranger, "pending", 0)
	got, err := f.repo.WithoutAI(ctx, f.tenant, []aiaccess.Subject{aiaccess.Group(team), aiaccess.Person(listed), aiaccess.Person(stranger)})
	if err != nil || len(got) != 1 || got[0] != alone {
		t.Errorf("who waits without AI: %v %v, want only %s", got, err, alone)
	}
}

// The upgrade tells the owners and administrators of an organization where
// somebody used AI lately, once and with the number, and nobody else.
func TestAIAccess_UpgradeNotice_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	ctx := context.Background()
	admin, an, binh, long := f.person(f.tenant, "Admin"), f.person(f.tenant, "An"), f.person(f.tenant, "Binh"), f.person(f.tenant, "Long ago")
	quiet := f.person(f.other, "Quiet admin")
	for _, id := range []shared.ID{admin, quiet} {
		f.exec(`UPDATE tenant_members SET role = 'admin' WHERE user_id = $1`, id.String())
		f.exec(`UPDATE user_roles SET role_id = $2 WHERE user_id = $1`, id.String(), role.AdminRoleID.String())
	}
	f.question(f.tenant, an, "completed", 2)
	f.question(f.tenant, an, "completed", 3)
	f.question(f.tenant, binh, "completed", 29)
	f.question(f.tenant, long, "completed", 31)
	f.question(f.other, quiet, "completed", 60)
	files, err := filepath.Glob("../../../migrations/*_ai_access_notice.up.sql")
	if err != nil || len(files) != 1 {
		t.Fatalf("the migration: %v %v", files, err)
	}
	sqlText, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }() // other organizations of this database are told too
	if _, err := tx.ExecContext(ctx, string(sqlText)); err != nil {
		t.Fatal(err)
	}
	var told, params string
	if err := tx.QueryRowContext(ctx, `SELECT string_agg(audience_id::text, ','), COALESCE(min(message_params::text), '') FROM notifications
		WHERE message_code = 'ai_access.choose' AND tenant_id IN ($1, $2)`, f.tenant.String(), f.other.String()).Scan(&told, &params); err != nil {
		t.Fatal(err)
	}
	if told != admin.String() || params != `{"count": 2}` {
		t.Errorf("told %q with %s, want the administrator %s with 2 people", told, params, admin)
	}
}

// connection stores one connected AI application of the person: made and last used
// that many days ago (used < 0: never), revoked or not.
func (f *aiAccessFixture) connection(tenant, person shared.ID, made, used int, revoked bool) {
	f.t.Helper()
	client := shared.NewID().String()
	f.exec(`INSERT INTO mcp_oauth_clients (id, client_id, kind, tenant_id, name, redirect_uris)
		VALUES ($1::uuid, 'client-' || $1::text, 'organization', $2, 'Desk', ARRAY['http://127.0.0.1:33418/callback'])`, client, tenant.String())
	f.exec(`INSERT INTO mcp_oauth_grants (tenant_id, user_id, client_ref, resource, scopes, created_at, last_used_at, expires_at, revoked_at)
		VALUES ($1, $2, $3, 'r', ARRAY['mcp:findings.read'], now() - make_interval(days => $4),
			CASE WHEN $5 >= 0 THEN now() - make_interval(days => $5) END, now() + interval '1 day', CASE WHEN $6 THEN now() END)`,
		tenant.String(), person.String(), client, made, used, revoked)
}

// key stores one API key of the person used today, with a call over MCP or not.
func (f *aiAccessFixture) key(tenant, person shared.ID, overMCP bool) {
	f.t.Helper()
	id := shared.NewID().String()
	f.exec(`INSERT INTO api_keys (id, tenant_id, user_id, name, key_hash, key_prefix, last_used_at)
		VALUES ($1::uuid, $2, $3, 'key-' || $1::text, 'hash-' || $1::text, 'oct_x', now())`, id, tenant.String(), person.String())
	if overMCP {
		f.exec(`INSERT INTO audit_logs (tenant_id, actor_id, action, resource_type, resource_id, result, severity, message, metadata)
			VALUES ($1, $2, 'mcp.tool_called', 'mcp_tool', 'list_findings', 'success', 'low', 'm', jsonb_build_object('api_key_id', $3::text))`,
			tenant.String(), person.String(), id)
	}
}

// admin is a member who may choose who can use AI.
func (f *aiAccessFixture) admin(tenant shared.ID, name string) shared.ID {
	f.t.Helper()
	id := f.person(tenant, name)
	f.exec(`UPDATE tenant_members SET role = 'admin' WHERE user_id = $1`, id.String())
	f.exec(`UPDATE user_roles SET role_id = $2 WHERE user_id = $1`, id.String(), role.AdminRoleID.String())
	return id
}

// The people who used an outside AI application lately are offered too: by their
// connection, or by a key that called MCP, the last user first.
func TestAIAccess_LatelyOverMCP_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	key, used, unused := f.person(f.tenant, "Key"), f.person(f.tenant, "Used"), f.person(f.tenant, "Never used")
	old, plain, gone := f.person(f.tenant, "Old"), f.person(f.tenant, "Only REST"), f.person(f.tenant, "Gone")
	stranger := f.person(f.other, "Stranger")
	f.key(f.tenant, key, true)
	f.key(f.tenant, plain, false)
	f.connection(f.tenant, used, 90, 2, true)
	f.connection(f.tenant, unused, 5, -1, false)
	f.connection(f.tenant, old, 60, 31, false)
	f.connection(f.tenant, gone, 5, 1, false)
	f.connection(f.other, stranger, 5, 1, false)
	f.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, gone.String())
	got, err := f.repo.Lately(context.Background(), f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(got))
	for _, e := range got {
		names = append(names, e.Name)
	}
	if want := []string{"Key", "Used", "Never used"}; !slices.Equal(names, want) {
		t.Errorf("offered %v, want %v", names, want)
	}
}

// Organizations whose people used AI only over MCP are told too, each owner and
// administrator once, whatever ran before; undoing takes back only unread ones.
func TestAIAccess_UpgradeNoticeOverMCP_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	ctx := context.Background()
	org := func() shared.ID { return seedTestTenant(ctx, t, f.db) }
	only, mixed, past, left, has, wrote, others := f.tenant, org(), org(), org(), org(), org(), f.other
	admins := map[string]shared.ID{}
	for name, id := range map[string]shared.ID{"only": only, "mixed": mixed, "past": past, "left": left, "has": has, "wrote": wrote, "others": others} {
		admins[name] = f.admin(id, name)
	}
	second := f.admin(only, "second")
	an := f.person(only, "An")
	f.connection(only, an, 90, 1, false)
	f.connection(only, an, 3, -1, false)
	f.connection(only, f.person(only, "Binh"), 40, 29, true)
	f.key(only, f.person(only, "Key"), true)
	asked := f.person(mixed, "Asked")
	f.question(mixed, asked, "completed", 1)
	f.connection(mixed, f.person(mixed, "Connected"), 5, 1, false)
	f.connection(past, f.person(past, "Revoked"), 90, 31, true)
	f.connection(past, f.person(past, "Never used"), 31, -1, false)
	gone := f.person(left, "Gone")
	f.connection(left, gone, 5, 1, false)
	f.exec(`DELETE FROM user_roles WHERE user_id = $1`, gone.String())
	f.exec(`DELETE FROM tenant_members WHERE user_id = $1`, gone.String())
	may := f.person(has, "May")
	f.connection(has, may, 5, 1, false)
	if _, err := f.repo.Set(ctx, has, nil, aiaccess.Use, []aiaccess.Subject{aiaccess.Person(may)}); err != nil {
		t.Fatal(err)
	}
	f.key(wrote, f.person(wrote, "Only REST"), false)

	// As the schema owner, like an upgrade.
	tx, err := testdb.OpenMigrator(t).BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }() // other organizations of this database are told too
	run := func(name string) {
		t.Helper()
		files, err := filepath.Glob("../../../migrations/*_" + name + ".sql")
		if err != nil || len(files) != 1 {
			t.Fatalf("the migration %s: %v %v", name, files, err)
		}
		text, err := os.ReadFile(files[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, string(text)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// The migration drops it at its commit; here all runs share one transaction.
		if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS ai_used_over_mcp`); err != nil {
			t.Fatal(err)
		}
	}
	told := func(when string, want map[shared.ID]string) {
		t.Helper()
		rows, err := tx.QueryContext(ctx, `SELECT audience_id, message_params ->> 'count' FROM notifications
			WHERE message_code = 'ai_access.choose' AND tenant_id = ANY ($1::uuid[])`,
			pq.Array([]string{only.String(), mixed.String(), past.String(), left.String(), has.String(), wrote.String(), others.String()}))
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		got := map[shared.ID]string{}
		for rows.Next() {
			var who, count string
			if err := rows.Scan(&who, &count); err != nil {
				t.Fatal(err)
			}
			id, _ := shared.IDFromString(who)
			got[id] += count + " " // twice shows as two numbers
		}
		if rows.Err() != nil || !maps.Equal(got, want) {
			t.Errorf("%s: told %v, want %v (%v)", when, got, want, rows.Err())
		}
	}
	all := map[shared.ID]string{admins["only"]: "3 ", second: "3 ", admins["mixed"]: "1 "}
	run("ai_access_notice.up")
	told("the first notice alone", map[shared.ID]string{admins["mixed"]: "1 "})
	run("ai_access_notice_mcp.up")
	told("up", all)
	run("ai_access_notice_mcp.up")
	told("up twice", all)
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_reads (notification_id, user_id)
		SELECT id, audience_id FROM notifications WHERE audience_id = $1`, second.String()); err != nil {
		t.Fatal(err)
	}
	run("ai_access_notice_mcp.down")
	told("down keeps what was read and the first notice", map[shared.ID]string{second: "3 ", admins["mixed"]: "1 "})
	run("ai_access_notice_mcp.up")
	told("up again", all)
}
