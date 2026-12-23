package postgres

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Deleting an organization or a person works with labeled rows in every
// labeled table, whichever cascade the database runs first. The order follows
// the names of the internal triggers, which carry a growing number: compared
// as text, it differs between a new and an old database. Every labeled table
// has a cascading key to tenants of its own, so its rows go in the same round
// as the labels, before any key to a label is checked. The control is a table
// without one: with the labels first it stops the deletion, which also shows
// that the order is really forced.
func TestViaLabel_DeletesInEitherCascadeOrder(t *testing.T) {
	db := testdb.PrivateDatabase(t, "labeldel", "../../../migrations")
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var superuser bool
	if err := tx.QueryRowContext(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&superuser); err != nil {
		t.Fatal(err)
	}
	if !superuser {
		testdb.Skipf(t, "needs DATABASE_ADMIN_URL as a superuser to force the cascade order")
	}

	s := &schemaSeeder{t: t, ctx: ctx, tx: tx, rows: map[string]map[string]any{}, lastErr: map[string]string{},
		tenantID: shared.NewID().String(), userID: shared.NewID().String()}
	mustExecTx(t, tx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'label delete', $2)`, s.tenantID, "labeldel-"+s.tenantID)
	mustExecTx(t, tx, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'Label Delete')`, s.userID, s.userID+"@example.test")
	s.tables = loadSchema(t, ctx, tx)
	// The label first: every row the transaction writes after it carries it.
	if !s.trySeed(s.tables["via_labels"], true) {
		t.Fatalf("seed a label: %s", s.lastErr["via_labels"])
	}
	delete(s.tables, "via_labels") // seeded; a second label would replace the current one
	tables := labelKeyTables(t, tx)
	if len(tables) < 12 {
		t.Fatalf("%d tables with a key to via_labels", len(tables))
	}
	// Only the labeled tables and what their rows need: other keys of the
	// schema have an order of their own to answer for.
	keep := append([]string{"assets", "findings", "scans", "scan_workflows", "remediation_actions"}, tables...)
	for name, st := range s.tables {
		if st.hasTn && name != "tenants" && !slices.Contains(keep, name) {
			delete(s.tables, name)
		}
	}
	if failed := s.seedAll(); len(failed) > 0 {
		t.Fatalf("could not seed: %s", strings.Join(failed, "; "))
	}
	mustExecTx(t, tx, `SELECT set_config('openctem.via_label', '', true)`)

	labeled := func() map[string]int {
		t.Helper()
		out := map[string]int{}
		for _, tbl := range tables {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+quoteIdent(tbl)+` WHERE tenant_id = $1 AND via_id IS NOT NULL`, s.tenantID).Scan(&n); err != nil {
				t.Fatalf("count %s: %v", tbl, err)
			}
			out[tbl] = n
		}
		return out
	}
	for tbl, n := range labeled() {
		if n == 0 {
			t.Errorf("%s has no labeled row: the test does not cover it", tbl)
		}
	}

	refs := loadRefFKs(t, db)
	attempt := func(parent, id, order string, prepare func()) error {
		t.Helper()
		mustExecTx(t, tx, `SAVEPOINT attempt`)
		defer mustExecTx(t, tx, `ROLLBACK TO SAVEPOINT attempt`)
		if prepare != nil {
			prepare()
		}
		forceCascadeOrder(t, tx, parent, "via_labels", order)
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+parent+` WHERE id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil { // what the commit checks
			return err
		}
		for tbl, n := range labeled() {
			// A person's account takes only the rows that belong to it.
			gone := parent == "tenants" || hasUserCascade(refs, tbl)
			if gone != (n == 0) {
				t.Errorf("after deleting from %s, labels %s: %s has %d labeled rows, want them gone: %v", parent, order, tbl, n, gone)
			}
		}
		return nil
	}
	for _, order := range []string{"first", "last"} {
		if err := attempt("tenants", s.tenantID, order, nil); err != nil {
			t.Errorf("delete the organization, labels %s: %v", order, err)
		}
		if err := attempt("users", s.userID, order, nil); err != nil {
			t.Errorf("delete the person, labels %s: %v", order, err)
		}
	}

	// The control: rows that go only with the timeline entry they belong to.
	probe := func() {
		mustExecTx(t, tx, `CREATE TABLE label_order_probe (
			activity_id uuid REFERENCES finding_activities (id) ON DELETE CASCADE,
			via_id uuid, tenant_id uuid, FOREIGN KEY (via_id, tenant_id) REFERENCES via_labels (id, tenant_id))`)
		mustExecTx(t, tx, `INSERT INTO label_order_probe SELECT id, via_id, tenant_id FROM finding_activities WHERE tenant_id = $1 AND via_id IS NOT NULL`, s.tenantID)
	}
	var pe *pq.Error
	if err := attempt("tenants", s.tenantID, "first", probe); !errors.As(err, &pe) || pe.Code != "23503" {
		t.Errorf("control, labels first: %v, want a foreign key violation", err)
	}
	if err := attempt("tenants", s.tenantID, "last", probe); err != nil {
		t.Errorf("control, labels last: %v", err)
	}
}

// A labeled table without a cascading key of its own to tenants would stop
// the deletion of an organization on some databases and not on others.
func TestViaLabel_LabeledTablesGoWithTheOrganization(t *testing.T) {
	db := openDeleteTestDB(t)
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, tbl := range labelKeyTables(t, tx) {
		var ok bool
		if err := tx.QueryRowContext(context.Background(), `SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE contype = 'f' AND confdeltype = 'c'
			AND conrelid = $1::regclass AND confrelid = 'tenants'::regclass)`, tbl).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Errorf("%s has a key to via_labels but no key to tenants with ON DELETE CASCADE", tbl)
		}
	}
}

// labelKeyTables lists the tables with a foreign key to via_labels.
func labelKeyTables(t *testing.T, tx *sql.Tx) []string {
	t.Helper()
	rows, err := tx.QueryContext(context.Background(), `SELECT conrelid::regclass::text FROM pg_constraint
		WHERE contype = 'f' AND confrelid = 'via_labels'::regclass ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var tbl string
		if err := rows.Scan(&tbl); err != nil {
			t.Fatal(err)
		}
		out = append(out, tbl)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// forceCascadeOrder makes the cascade from parent to child run before ("first")
// or after ("last") every other cascade of parent, until the savepoint is
// rolled back. It needs a superuser.
func forceCascadeOrder(t *testing.T, tx *sql.Tx, parent, child, order string) {
	t.Helper()
	name := "RI_ConstraintTrigger_a_0" // as text, before every number
	if order == "last" {
		name = "RI_ConstraintTrigger_a_z"
	}
	var trigger string
	if err := tx.QueryRowContext(context.Background(), `SELECT g.tgname::text FROM pg_trigger g JOIN pg_proc p ON p.oid = g.tgfoid
		WHERE p.proname IN ('RI_FKey_cascade_del', 'RI_FKey_setnull_del')
		  AND g.tgrelid = $1::regclass AND g.tgconstrrelid = $2::regclass`, parent, child).Scan(&trigger); err != nil {
		t.Fatalf("the cascade from %s to %s: %v", parent, child, err)
	}
	mustExecTx(t, tx, `ALTER TRIGGER `+quoteIdent(trigger)+` ON `+quoteIdent(parent)+` RENAME TO `+quoteIdent(name))
}
