package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Who can verify: findings:verify through a role or a team, active members of
// this organization only.
func TestFindingVerifiers_CountsTeamRoles_DB(t *testing.T) {
	f := newWhoVerifiesFixture(t)
	all, err := NewScopeActorRepository(f.db).FindingVerifiers(context.Background(), f.org)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, v := range all {
		got[v.UserID] = true
	}
	if len(got) != 2 || !got[f.owner.String()] || !got[f.viaTeam.String()] {
		t.Errorf("verifiers %v, want the owner %s and the team member %s", got, f.owner, f.viaTeam)
	}
}

// A bulk of 1,000 asks once per question, not once per finding.
func TestFixers_BulkOfThousand_DB(t *testing.T) {
	f := newWhoVerifiesFixture(t)
	ctx := context.Background()
	f.exec(`INSERT INTO findings (id, tenant_id, source, tool_name, message, severity, fingerprint, status)
		SELECT gen_random_uuid(), $1::uuid, 'sast', 't', 'm', 'low', 'bulk-' || $1::text || n, 'fix_applied' FROM generate_series(1, 1000) n`, f.org.String())
	f.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes, source)
		SELECT tenant_id, id, 'status_changed', 'user', $2::uuid, '{"old_status":"in_progress","new_status":"fix_applied"}'::jsonb, 'api' FROM findings WHERE tenant_id = $1`,
		f.org.String(), f.fixer.String())
	rows, err := f.db.QueryContext(ctx, `SELECT id::text FROM findings WHERE tenant_id = $1`, f.org.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var ids []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	svc := finding.NewVulnerabilityService(NewVulnerabilityRepository(f.db), NewFindingRepository(f.db), logger.NewNop())
	svc.SetVerifierDirectory(NewScopeActorRepository(f.db))
	svc.SetDataScope(f.enforcer)
	start := time.Now()
	got, err := svc.Fixers(ctx, f.org, f.fixer, ids)
	if err != nil || len(got) != 1000 {
		t.Fatalf("fixers of %d (%v)", len(got), err)
	}
	for id, x := range got {
		if x.UserID != f.fixer || !x.OtherVerifier {
			t.Fatalf("%s: %+v", id, x)
		}
	}
	took := time.Since(start)
	t.Logf("1000 findings: %s", took)
	if took > 2*time.Second {
		t.Errorf("1000 findings took %s", took)
	}
}

type whoVerifiesFixture struct {
	db                         *DB
	enforcer                   *datascope.Enforcer
	exec                       func(q string, args ...any)
	org, owner, fixer, viaTeam shared.ID
}

// An organization with an owner, a fixer, someone who holds findings:verify
// through a team, and people who must not count: suspended, and in another
// organization.
func newWhoVerifiesFixture(t *testing.T) *whoVerifiesFixture {
	raw := openSensorDB(t)
	ctx := context.Background()
	f := &whoVerifiesFixture{db: &DB{DB: raw}, org: shared.NewID(), owner: shared.NewID(), fixer: shared.NewID(), viaTeam: shared.NewID()}
	f.enforcer = datascope.New(NewDataScopeRepository(f.db), nil, logger.NewNop())
	f.exec = func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	other, team, role, gone, foreign := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{f.org, other} {
		f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, id.String(), "wv-"+id.String())
	}
	t.Cleanup(func() { _, _ = raw.ExecContext(ctx, `DELETE FROM findings WHERE tenant_id = $1`, f.org.String()) })
	member := func(id, org shared.ID, role string) {
		f.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'n')`, id.String(), id.String()+"@example.com")
		f.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`, id.String(), org.String(), role)
	}
	member(f.owner, f.org, "owner")
	member(f.fixer, f.org, "viewer")
	member(f.viaTeam, f.org, "viewer")
	member(gone, f.org, "viewer")
	member(foreign, other, "owner")
	f.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Reviewers', $3)`, team.String(), f.org.String(), team.String())
	f.exec(`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level) VALUES ($1, $2, 'reviewer', 'Reviewer', 20)`, role.String(), f.org.String())
	f.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, 'findings:verify')`, role.String())
	f.exec(`INSERT INTO group_role_bindings (tenant_id, group_id, role_id) VALUES ($1, $2, $3)`, f.org.String(), team.String(), role.String())
	for _, id := range []shared.ID{f.viaTeam, gone} {
		f.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, team.String(), id.String())
	}
	f.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1`, gone.String())
	return f
}
