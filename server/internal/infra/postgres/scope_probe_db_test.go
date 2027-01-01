package postgres

import (
	"context"
	"slices"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// The scope rule is written twice, to be joined (ScopeSQL) and to be looked up
// row by row (ScopeProbeSQL). Both must admit exactly the same assets.
//
// DB-gated: needs DATABASE_URL pointing at a scratch database.
func TestScopeProbe_SameAssetsAsTheScopeRule_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	names := map[string]string{}
	asset := func(org shared.ID, name string) string {
		id := shared.NewID().String()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`, id, org.String(), name)
		names[id] = name
		return id
	}
	seen, unseen, removed := asset(tenant, "seen"), asset(tenant, "unseen"), asset(tenant, "removed")
	hidden, foreign := asset(tenant, "hidden"), asset(other, "foreign")
	program := shared.NewID().String()
	mustExec(t, db, `INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility) VALUES ($1, $2, 'p', repeat('a', 64), 'private')`, program, tenant.String())
	mustExec(t, db, `UPDATE assets SET program_only = TRUE WHERE id = $1`, hidden)
	mustExec(t, db, `INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`, tenant.String(), hidden, program)

	person := func() shared.ID {
		id := shared.NewID()
		mustExec(t, db, `INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@example.com', 'scope probe')`, id.String())
		t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id.String()) })
		return id
	}
	may := func(user, org shared.ID, assets ...string) {
		for _, a := range assets {
			mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, user.String(), org.String(), a)
		}
	}
	member, nobody := person(), person()
	may(member, tenant, seen, removed, hidden)
	may(member, other, foreign)
	mustExec(t, db, `DELETE FROM user_accessible_assets WHERE user_id = $1 AND asset_id = $2`, member.String(), removed)

	all := []string{seen, unseen, removed, hidden, foreign}
	admitted := func(rule func(string, *shared.DataScope, int) (string, []any), scope *shared.DataScope) []string {
		t.Helper()
		cond, args := rule("a.id", scope, 2)
		rows, err := db.QueryContext(ctx, `SELECT a.id::text FROM assets a WHERE a.id = ANY ($1::uuid[]) AND `+cond, append([]any{pq.Array(all)}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		got := []string{}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			got = append(got, names[id])
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		slices.Sort(got)
		return got
	}
	for _, c := range []struct {
		name  string
		scope *shared.DataScope
		want  []string
	}{
		// The statement names the organization itself; an unrestricted scope
		// only leaves out what is hidden from the person.
		{"unrestricted", &shared.DataScope{TenantID: tenant, UserID: member, Unrestricted: true}, []string{"foreign", "removed", "seen", "unseen"}},
		{"restricted, one access row removed", &shared.DataScope{TenantID: tenant, UserID: member}, []string{"seen"}},
		{"no access rows", &shared.DataScope{TenantID: tenant, UserID: nobody}, []string{}},
		{"the same person in another organization", &shared.DataScope{TenantID: other, UserID: member}, []string{"foreign"}},
		{"unset organization", &shared.DataScope{UserID: member}, []string{}},
		{"unset person", &shared.DataScope{TenantID: tenant}, []string{}},
		{"unset scope", &shared.DataScope{}, []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rule, probe := admitted(filterspec.ScopeSQL, c.scope), admitted(filterspec.ScopeProbeSQL, c.scope)
			if !slices.Equal(rule, c.want) || !slices.Equal(probe, c.want) {
				t.Errorf("ScopeSQL admits %v, ScopeProbeSQL %v, want %v", rule, probe, c.want)
			}
		})
	}
	// No scope at all is never read as "everything".
	for name, rule := range map[string]func(string, *shared.DataScope, int) (string, []any){"ScopeSQL": filterspec.ScopeSQL, "ScopeProbeSQL": filterspec.ScopeProbeSQL} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s gave a condition for no scope", name)
				}
			}()
			rule("a.id", nil, 1)
		}()
	}
}
