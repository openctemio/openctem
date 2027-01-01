package integration

// Migrations join_requests_remediator_role(_validate) let a join request
// carry Remediator; going back turns such requests into viewer. Runs on a
// private database.

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestMigrationJoinRequestRemediator(t *testing.T) {
	const dir = "../../migrations"
	from := testdb.MigrationVersion(t, dir, "join_requests_remediator_role")
	to := testdb.MigrationVersion(t, dir, "join_requests_remediator_role_validate")
	db := testdb.PrivateDatabase(t, "migjoinrole", dir)
	testdb.Migrate(t, db, dir, from, to, true)
	ctx := context.Background()
	const (
		tenant = "a3333333-3333-4333-8333-333333333333"
		user   = "d7777777-7777-4777-8777-777777777777"
		insert = `INSERT INTO organization_join_requests (id, tenant_id, user_id, status, requested_role, decided_role, expires_at)
			VALUES (gen_random_uuid(), $1, $2, 'approved', $3, $3, now())`
	)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'a', 'mig-join-role')`, tenant)
	exec(`INSERT INTO users (id, email, name) VALUES ($1, 'u@migjoin.example', 'u')`, user)
	exec(insert, tenant, user, "member")
	roles := func() (out string) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT string_agg(requested_role || '/' || decided_role, ',' ORDER BY requested_role)
			FROM organization_join_requests WHERE tenant_id = $1`, tenant).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	testdb.Migrate(t, db, dir, from, to, false)
	exec(insert, tenant, user, "fixer")
	if got := roles(); got != "fixer/fixer,member/member" {
		t.Errorf("after the upgrade: %s", got)
	}

	testdb.Migrate(t, db, dir, from, to, true)
	if got := roles(); got != "member/member,viewer/viewer" {
		t.Errorf("after going back: %s", got)
	}
	if _, err := db.ExecContext(ctx, insert, tenant, user, "fixer"); err == nil {
		t.Error("the previous release's check refuses fixer")
	}
	testdb.Migrate(t, db, dir, from, to, false)
}

// The next pair adds the role's coming key; going back keeps the role, under the
// key the previous release reads.
func TestMigrationJoinRequestNextKey(t *testing.T) {
	const dir = "../../migrations"
	from := testdb.MigrationVersion(t, dir, "join_request_role_next_key")
	to := testdb.MigrationVersion(t, dir, "join_request_role_next_key_validate")
	db := testdb.PrivateDatabase(t, "migjoinkey", dir)
	const (
		tenant = "a4444444-4444-4444-8444-444444444444"
		user   = "d8888888-8888-4888-8888-888888888888"
		insert = `INSERT INTO organization_join_requests (id, tenant_id, user_id, status, requested_role, decided_role, expires_at)
			VALUES (gen_random_uuid(), $1, $2, 'approved', $3, $3, now())`
	)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'a', 'mig-join-key')`, tenant)
	exec(`INSERT INTO users (id, email, name) VALUES ($1, 'u@migjoinkey.example', 'u')`, user)
	exec(insert, tenant, user, "remediator")
	exec(insert, tenant, user, "fixer")

	testdb.Migrate(t, db, dir, from, to, true)
	var left int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM organization_join_requests
		WHERE tenant_id = $1 AND requested_role = 'fixer' AND decided_role = 'fixer'`, tenant).Scan(&left); err != nil || left != 2 {
		t.Errorf("after going back: %d requests as fixer, %v", left, err)
	}
	if _, err := db.ExecContext(t.Context(), insert, tenant, user, "remediator"); err == nil {
		t.Error("the previous release's check refuses the coming key")
	}
	testdb.Migrate(t, db, dir, from, to, false)
	exec(insert, tenant, user, "remediator")
}
