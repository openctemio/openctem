package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	roledom "github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"

	"github.com/openctemio/openctem/server/pkg/domain/proxypool"
)

// cascadeOrderDatabase opens a migrated database of the test's own, as the
// owner of its schema, and the function that puts the cascades of a delete in
// one table in the order their keys were created, or in the opposite one.
// Postgres fires them by name, and a name ends in an object number compared as
// text (..._103529 comes before ..._96395), so on a server whose numbers grew
// past a power of ten either order can meet either pair of tables.
//
// The order is changed only through this function: it renames the database's
// own triggers, which no shared database may see.
func cascadeOrderDatabase(ctx context.Context, t *testing.T, prefix string) (*sql.DB, func(table string, reversed bool) int) {
	t.Helper()
	db := testdb.PrivateDatabase(t, prefix, "../../../migrations")
	return db, func(table string, reversed bool) int {
		t.Helper()
		names := catalogNames(ctx, t, db, `SELECT tgname FROM pg_trigger WHERE tgrelid = $1::regclass AND tgisinternal AND tgtype & 8 = 8 ORDER BY oid`, table)
		if reversed {
			slices.Reverse(names)
		}
		for i, n := range names {
			if _, err := db.ExecContext(ctx, fmt.Sprintf(`ALTER TRIGGER %q ON %q RENAME TO "order_%t_%05d"`, n, table, reversed, i)); err != nil {
				t.Fatalf("rename a cascade in the private database: %v", err)
			}
		}
		return len(names)
	}
}

// catalogNames reads one column of names.
func catalogNames(ctx context.Context, t *testing.T, db *sql.DB, q string, args ...any) []string {
	t.Helper()
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return names
}

type blockedOrganization struct {
	tenant, pool, tool, role shared.ID
}

// seedBlockedOrganization creates an organization in which every key that
// blocks a deletion is in use: a pool a sensor uses, a tool a workflow step
// runs, a role a team grants, a scope snapshot a run refers to.
func seedBlockedOrganization(ctx context.Context, t *testing.T, db *sql.DB) blockedOrganization {
	t.Helper()
	o := blockedOrganization{tenant: seedTestTenant(ctx, t, db), pool: shared.NewID(), tool: shared.NewID(), role: shared.NewID()}
	tid := o.tenant.String()
	sensor, workflow, group, run := shared.NewID().String(), shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	short := tid[len(tid)-8:]
	for _, s := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO sensors (id, tenant_id, name, api_key_hash, api_key_prefix, status) VALUES ($1, $2, 's', $3, $4, 'active')`, []any{sensor, tid, "h-" + tid, short}},
		{`INSERT INTO proxy_pools (id, tenant_id, name) VALUES ($1, $2, 'pool')`, []any{o.pool.String(), tid}},
		{`INSERT INTO proxy_sensor_assignments (tenant_id, sensor_id, mode, pool_id) VALUES ($1, $2, 'pool', $3)`, []any{tid, sensor, o.pool.String()}},
		{`INSERT INTO tools (id, tenant_id, name, display_name) VALUES ($1, $2, $3, 'Own tool')`, []any{o.tool.String(), tid, "own-" + short}},
		{`INSERT INTO scan_workflows (id, tenant_id, name) VALUES ($1, $2, 'workflow')`, []any{workflow, tid}},
		{`INSERT INTO scan_workflow_steps (scan_workflow_id, step_key, name, step_order, tool_id) VALUES ($1, 'one', 'One', 1, $2)`, []any{workflow, o.tool.String()}},
		{`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Team', $3)`, []any{group, tid, "team-" + short}},
		{`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level) VALUES ($1, $2, $3, 'Own role', 10)`, []any{o.role.String(), tid, "own-" + short}},
		{`INSERT INTO group_role_bindings (group_id, tenant_id, role_id) VALUES ($1, $2, $3)`, []any{group, tid, o.role.String()}},
		{`INSERT INTO scan_runs (id, tenant_id, trigger_type, status, kind) VALUES ($1, $2, 'manual', 'completed', 'system')`, []any{run, tid}},
		{`INSERT INTO scope_snapshots (tenant_id, sha256, body) VALUES ($1, repeat('a', 64), '{}')`, []any{tid}},
		{`INSERT INTO scan_run_scope_snapshots (tenant_id, run_id, sha256) VALUES ($1, $2, repeat('a', 64))`, []any{tid, run}},
	} {
		if _, err := db.ExecContext(ctx, s.q, s.args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, s.q)
		}
	}
	return o
}

// An organization in which every blocking key is in use is deleted whatever
// order the database fires its cascades in, and nothing of it is left. Each
// block itself stays: something in use is still not deleted on its own, with
// the same answer.
func TestOrganizationDelete_InAnyCascadeOrder_DB(t *testing.T) {
	ctx := context.Background()
	db, order := cascadeOrderDatabase(ctx, t, "orgorder")
	d := &DB{DB: db}
	for _, reversed := range []bool{false, true} {
		t.Run(fmt.Sprintf("reversed=%t", reversed), func(t *testing.T) {
			if n := order("tenants", reversed); n < 100 {
				t.Fatalf("only %d cascades on tenants", n)
			}
			o := seedBlockedOrganization(ctx, t, db)

			if err := NewProxyPoolRepository(d).DeletePool(ctx, o.tenant, o.pool); err != proxypool.ErrPoolInUse { //nolint:errorlint // the exact answer
				t.Errorf("a pool in use: %v", err)
			}
			if err := NewRoleRepository(d).Delete(ctx, roledom.MustParseID(o.tenant.String()), roledom.MustParseID(o.role.String())); err != roledom.ErrRoleInUse { //nolint:errorlint // the exact answer
				t.Errorf("a role a team grants: %v", err)
			}
			if err := NewToolRepository(d).DeleteTenantTool(ctx, o.tenant, o.tool); !isForeignKeyViolation(err) {
				t.Errorf("a tool a workflow runs: %v", err)
			}
			if _, err := db.ExecContext(ctx, `DELETE FROM scope_snapshots WHERE tenant_id = $1`, o.tenant.String()); !isForeignKeyViolation(err) {
				t.Errorf("a scope snapshot a run refers to: %v", err)
			}

			if err := NewTenantRepository(d).Delete(ctx, o.tenant); err != nil {
				t.Fatalf("delete the organization: %v", err)
			}
			for _, table := range []string{"sensors", "proxy_pools", "proxy_sensor_assignments", "tools", "scan_workflows", "groups", "roles",
				"group_role_bindings", "scan_runs", "scope_snapshots", "scan_run_scope_snapshots"} {
				var left int
				if err := db.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` WHERE tenant_id = $1`, o.tenant.String()).Scan(&left); err != nil || left != 0 {
					t.Errorf("%d rows left in %s (%v)", left, table, err)
				}
			}
		})
	}
}

// A deletion that fails in the middle leaves the organization as it was, the
// rows it releases first included.
func TestOrganizationDelete_FailureChangesNothing_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "orgfail", "../../../migrations")
	ctx := context.Background()
	o := seedBlockedOrganization(ctx, t, db)
	if _, err := db.ExecContext(ctx, `
		CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$;
		CREATE TRIGGER refuse_delete AFTER DELETE ON roles FOR EACH ROW EXECUTE FUNCTION refuse_delete()`); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		t.Helper()
		var parts []string
		for _, table := range []string{"tenants", "sensors", "proxy_pools", "proxy_sensor_assignments", "tools", "scan_workflows", "scan_workflow_steps",
			"groups", "roles", "group_role_bindings", "scan_runs", "scope_snapshots", "scan_run_scope_snapshots"} {
			var sum string
			if err := db.QueryRowContext(ctx, `SELECT count(*) || ':' || COALESCE(md5(string_agg(t::text, '|' ORDER BY t::text)), '') FROM `+table+` t`).Scan(&sum); err != nil {
				t.Fatal(err)
			}
			parts = append(parts, table+"="+sum)
		}
		return strings.Join(parts, "\n")
	}
	before := state()
	if err := NewTenantRepository(&DB{DB: db}).Delete(ctx, o.tenant); err == nil || !strings.Contains(err.Error(), "refused by the test") {
		t.Fatalf("the deletion did not fail in the middle: %v", err)
	}
	if after := state(); after != before {
		t.Fatalf("a failed deletion changed the organization:\n%s\n--- was\n%s", after, before)
	}
}

// lateBlockingKeys lists the keys that can stop the deletion of a row of root
// depending on the order of the cascades: the row they protect goes in an
// earlier round of cascades than the row that refers to it. When both hang on
// root directly, all of them are gone before any key is checked. A key that is
// INITIALLY DEFERRED is checked at the commit, when both are gone, so it is
// not listed; DEFERRABLE alone is still checked at the statement.
const lateBlockingKeys = `
	WITH RECURSIVE walk(rel, depth) AS (
		SELECT $1::regclass::oid, 0
		UNION
		SELECT c.conrelid, w.depth + 1 FROM walk w
		JOIN pg_constraint c ON c.contype = 'f' AND c.confdeltype = 'c' AND c.confrelid = w.rel AND c.conrelid <> w.rel
		WHERE w.depth < 12),
	d AS (SELECT rel, min(depth) AS depth FROM walk GROUP BY rel)
	SELECT c.conrelid::regclass::text || ' (' || c.conname || ')'
	FROM pg_constraint c JOIN d parent ON parent.rel = c.confrelid LEFT JOIN d child ON child.rel = c.conrelid
	WHERE c.contype = 'f' AND c.confdeltype IN ('r', 'a') AND NOT c.condeferred AND c.conrelid <> c.confrelid AND parent.depth > 0
	  AND (child.depth IS NULL OR child.depth > parent.depth)
	ORDER BY 1`

// A new key of that kind fails here, not on an installation that has run for
// years. Give the table that refers its own key to tenants (ON DELETE
// CASCADE), make the key DEFERRABLE INITIALLY DEFERRED (the answer to deleting a
// row in use then comes at the commit), or add it to organizationReferrers.
func TestOrganizationDelete_NoUnhandledBlockingKey_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	for _, root := range []string{"tenants", "users"} {
		seen := map[string]bool{}
		for _, key := range catalogNames(ctx, t, db, lateBlockingKeys, root) {
			table, _, _ := strings.Cut(key, " ")
			seen[table] = true
			if root == "users" || !slices.ContainsFunc(organizationReferrers, func(r organizationReferrer) bool { return r.table == table }) {
				t.Errorf("deleting a row of %s can fail on %s, depending on the order of the cascades", root, key)
			}
		}
		if root == "tenants" {
			for _, r := range organizationReferrers {
				if !seen[r.table] {
					t.Errorf("%s no longer needs to be cleared first: take it out of organizationReferrers", r.table)
				}
			}
		}
	}
}

// The guard lists exactly the keys the database trips over: a key checked at
// the statement stops the deletion when its label goes first, whether it could
// be deferred or not; a deferred one does not, and still protects the label.
func TestLateBlockingKeys_AcceptsOnlyDeferredKeys_DB(t *testing.T) {
	ctx := context.Background()
	db, order := cascadeOrderDatabase(ctx, t, "lateblocking")
	exec := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	exec(`CREATE TABLE late_root (id int PRIMARY KEY);
		CREATE TABLE late_label (id int PRIMARY KEY, root_id int NOT NULL REFERENCES late_root ON DELETE CASCADE);
		CREATE TABLE late_mid (id int PRIMARY KEY, root_id int NOT NULL REFERENCES late_root ON DELETE CASCADE);
		CREATE TABLE late_deep (id int PRIMARY KEY, mid_id int NOT NULL REFERENCES late_mid ON DELETE CASCADE, label_id int NOT NULL)`)
	order("late_root", false) // the label goes first

	for _, tc := range []struct {
		name, key string
		late      bool
	}{
		{"restrict", "ON DELETE RESTRICT", true},
		{"no action", "", true},
		{"deferrable only", "DEFERRABLE INITIALLY IMMEDIATE", true},
		{"deferred", "DEFERRABLE INITIALLY DEFERRED", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec(`TRUNCATE late_root CASCADE;
				ALTER TABLE late_deep DROP CONSTRAINT IF EXISTS late_key;
				ALTER TABLE late_deep ADD CONSTRAINT late_key FOREIGN KEY (label_id) REFERENCES late_label ` + tc.key + `;
				INSERT INTO late_root VALUES (1); INSERT INTO late_label VALUES (1, 1);
				INSERT INTO late_mid VALUES (1, 1); INSERT INTO late_deep VALUES (1, 1, 1)`)

			var listed int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM (`+lateBlockingKeys+`) k`, "late_root").Scan(&listed); err != nil {
				t.Fatal(err)
			}
			if (listed == 1) != tc.late {
				t.Errorf("the guard lists %d keys", listed)
			}
			if _, err := db.ExecContext(ctx, `DELETE FROM late_label WHERE id = 1`); !isForeignKeyViolation(err) {
				t.Errorf("a label in use: %v", err)
			}
			if _, err := db.ExecContext(ctx, `DELETE FROM late_root WHERE id = 1`); isForeignKeyViolation(err) != tc.late || (err != nil && !tc.late) {
				t.Errorf("the deletion with the label first: %v", err)
			}
		})
	}
}
