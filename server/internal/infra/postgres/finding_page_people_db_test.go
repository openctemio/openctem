package postgres

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// What a page says of a person it names (pagePersonSQL) is what the question
// about that one person answers, for everyone whose rights can differ. Whether
// their data holds the finding is asked for the single finding only
// (TestReviewer_WhoMayHaveIt_DB).
func TestPagePeople_AreTheSingleQuestions_DB(t *testing.T) {
	db, ctx := openSensorDB(t), context.Background()
	repo := NewFindingRepository(&DB{DB: db})
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	tenant, other, asset, role, team := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{tenant, other} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'pp', 'pp-'||$1::text)`, id.String())
	}
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, 'pp.example.com', 'subdomain', 'active')`, asset.String(), tenant.String())
	exec(`INSERT INTO roles (id, tenant_id, slug, name, is_system, hierarchy_level) VALUES ($1::uuid, $2, 'pp-'||$1::text, 'Checks', FALSE, 10)`, role.String(), tenant.String())
	exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)`, role.String(), permission.FindingsVerify.String())
	exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1::uuid, $2, 'pp', 'pp-'||$1::text)`, team.String(), tenant.String())
	exec(`INSERT INTO group_role_bindings (tenant_id, group_id, role_id) VALUES ($1, $2, $3)`, tenant.String(), team.String(), role.String())

	const (
		joins   = `INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'viewer')`
		checks  = `INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`
		viaTeam = `INSERT INTO group_members (user_id, group_id, role) SELECT $1, group_id, 'member' FROM group_role_bindings WHERE tenant_id = $2 AND role_id = $3`
	)
	type person struct {
		name               string
		steps              []string // $1 the person, $2 the organization, $3 a role that may check
		elsewhere, service bool
		mayVerify          bool
	}
	people := []person{
		{name: "owner", steps: []string{`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'owner')`}, mayVerify: true},
		{name: "administrator", steps: []string{`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'admin')`}, mayVerify: true},
		{name: "viewer", steps: []string{joins}},
		{name: "own role", steps: []string{joins, checks}, mayVerify: true},
		{name: "role of a team", steps: []string{joins, viaTeam}, mayVerify: true},
		{name: "time in the team is over", steps: []string{joins, viaTeam, `UPDATE group_members SET expires_at = now() - interval '1 hour' WHERE user_id = $1`}},
		{name: "role taken away", steps: []string{joins, checks, `DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2 AND role_id = $3`}},
		{name: "membership suspended", steps: []string{joins, checks, `UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`}},
		{name: "membership over", steps: []string{joins, checks, `UPDATE tenant_members SET expires_at = now() - interval '1 hour' WHERE user_id = $1`}},
		{name: "account suspended", steps: []string{joins, checks, `UPDATE users SET status = 'suspended' WHERE id = $1`}},
		{name: "removed", steps: []string{joins, checks, `DELETE FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`}},
		{name: "owner elsewhere", elsewhere: true, steps: []string{`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'owner')`}},
		{name: "service account", service: true, steps: []string{joins, checks}},
	}
	ids, findings := make([]shared.ID, len(people)), make([]shared.ID, len(people))
	t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM findings WHERE tenant_id = $1`, `DELETE FROM users WHERE service_tenant_id = $1`, `DELETE FROM tenants WHERE id = $1`} {
			for _, id := range []shared.ID{tenant, other} {
				_, _ = db.ExecContext(ctx, q, id.String())
			}
		}
		for _, id := range ids {
			_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id.String())
		}
	})
	for i, p := range people {
		ids[i], findings[i] = shared.NewID(), shared.NewID()
		home := tenant
		if p.elsewhere {
			home = other
		}
		if p.service {
			exec(`INSERT INTO users (id, email, name, kind, service_tenant_id) VALUES ($1::uuid, $1::text||'@pp.test', $2, 'service', $3)`, ids[i].String(), p.name, home.String())
		} else {
			exec(`INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text||'@pp.test', $2)`, ids[i].String(), p.name)
		}
		for _, step := range p.steps {
			// The database wants exactly the arguments that a step names.
			args := []any{ids[i].String(), home.String(), role.String()}
			for !strings.Contains(step, "$"+strconv.Itoa(len(args))) {
				args = args[:len(args)-1]
			}
			exec(step, args...)
		}
		exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint, reviewer_id, reviewer_at)
			VALUES ($1::uuid, $2, $3, 'dast', 'tool', 'msg', 'high', 'new', 'pp-'||$1::text, $4, now())`, findings[i].String(), tenant.String(), asset.String(), ids[i].String())
	}

	page, err := repo.FindingPeople(ctx, tenant, findings)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range people {
		one := []shared.ID{ids[i]}
		verifies, err := repo.FindingVerifiersAmong(ctx, tenant, one)
		if err != nil {
			t.Fatal(err)
		}
		if verifies[ids[i]] != p.mayVerify {
			t.Errorf("%s, asked alone: may check %v", p.name, verifies[ids[i]])
		}
		got := page[findings[i]]
		if got.Reviewer == nil || got.Reviewer.Name != p.name || got.Reviewer.Able != p.mayVerify {
			t.Errorf("%s as the reviewer on a page = %+v, may check %v", p.name, got.Reviewer, p.mayVerify)
		}
	}
}
