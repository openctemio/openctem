package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

type labelFixture struct {
	t       *testing.T
	db      *DB
	tenant  shared.ID
	other   shared.ID
	person  shared.ID
	finding shared.ID
}

func newLabelFixture(t *testing.T) *labelFixture {
	t.Helper()
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	raw, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	f := &labelFixture{t: t, db: &DB{DB: raw}, tenant: shared.NewID(), other: shared.NewID(), person: shared.NewID(), finding: shared.NewID()}
	asset := shared.NewID()
	for _, tid := range []shared.ID{f.tenant, f.other} {
		f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Label IT', $2)`, tid.String(), "label-"+tid.String())
		t.Cleanup(func() {
			_, _ = raw.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tid.String())
		})
	}
	f.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'Example Person')`, f.person.String(), "label-"+f.person.String()+"@it.test")
	t.Cleanup(func() {
		_, _ = raw.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, f.person.String())
	})
	f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality) VALUES ($1, $2, $3, 'domain', 'low')`,
		asset.String(), f.tenant.String(), asset.String()+".example.com")
	f.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, severity, status, title, fingerprint, tool_name, message)
		VALUES ($1, $2, $3, 'dast', 'low', 'new', 'label', $4, 'nuclei', 'm')`,
		f.finding.String(), f.tenant.String(), asset.String(), f.finding.String())
	return f
}

func (f *labelFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.DB.ExecContext(context.Background(), q, args...); err != nil {
		f.t.Fatalf("%s: %v", strings.Fields(q)[:3], err)
	}
}

func (f *labelFixture) assistant() context.Context {
	return vialabel.With(context.Background(), vialabel.Connected(f.tenant, f.person, "https://assistant.example/client.json", "Desk Assistant"))
}

const insertActivitySQL = `INSERT INTO finding_activities (id, tenant_id, finding_id, activity_type, actor_id, actor_type, source)
	VALUES ($1, $2, $3, 'comment_added', $4, 'user', 'api')`

// via is the agent name on a timeline row's label ("" when it has none).
func (f *labelFixture) via(id shared.ID) string {
	f.t.Helper()
	var name sql.NullString
	if err := f.db.DB.QueryRowContext(context.Background(), `SELECT l.name FROM finding_activities a LEFT JOIN via_labels l ON l.id = a.via_id WHERE a.id = $1`,
		id.String()).Scan(&name); err != nil {
		f.t.Fatalf("read label: %v", err)
	}
	return name.String
}

// Every way a repository writes carries the label, although none of them
// names it; the same writes by a person carry none.
func TestViaLabel_EveryWritePathIsLabeled(t *testing.T) {
	f := newLabelFixture(t)
	args := func(id shared.ID) []any {
		return []any{id.String(), f.tenant.String(), f.finding.String(), f.person.String()}
	}
	paths := map[string]func(ctx context.Context, id shared.ID) error{
		"statement": func(ctx context.Context, id shared.ID) error {
			_, err := f.db.ExecContext(ctx, insertActivitySQL, args(id)...)
			return err
		},
		"transaction": func(ctx context.Context, id shared.ID) error {
			return f.db.Transaction(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, insertActivitySQL, args(id)...)
				return err
			})
		},
		"transaction, returning": func(ctx context.Context, id shared.ID) error {
			return f.db.Transaction(ctx, func(tx *sql.Tx) error {
				var got string
				return tx.QueryRowContext(ctx, insertActivitySQL+` RETURNING id`, args(id)...).Scan(&got)
			})
		},
		"bounded statement": func(ctx context.Context, id shared.ID) error {
			_, err := execWithTimeout(ctx, f.db.DB, timeoutBatch, insertActivitySQL, args(id)...)
			return err
		},
	}
	for name, write := range paths {
		t.Run(name, func(t *testing.T) {
			byAssistant := shared.NewID()
			if err := write(f.assistant(), byAssistant); err != nil {
				t.Fatalf("agent: %v", err)
			}
			if got := f.via(byAssistant); got != "Desk Assistant" {
				t.Errorf("agent's row is labeled %q, want Desk Assistant", got)
			}
			// The same connection pool afterwards: the label does not leak.
			for range 5 {
				byPerson := shared.NewID()
				if err := write(context.Background(), byPerson); err != nil {
					t.Fatalf("person: %v", err)
				}
				if got := f.via(byPerson); got != "" {
					t.Fatalf("a person's row is labeled %q", got)
				}
			}
		})
	}
}

// A writing query outside a transaction cannot carry the label, so an
// agent's is refused; reading and a person's write are not.
func TestViaLabel_UnlabelableWriteIsRefused(t *testing.T) {
	f := newLabelFixture(t)
	id := shared.NewID()
	var got string
	q := "\n-- a comment first\n" + insertActivitySQL + ` RETURNING id`
	args := []any{id.String(), f.tenant.String(), f.finding.String(), f.person.String()}
	if err := f.db.QueryRowContext(f.assistant(), q, args...).Scan(&got); err == nil {
		t.Fatal("an agent's write that cannot be labeled was accepted")
	}
	if err := refuseUnlabeled(f.assistant(), q); err == nil {
		t.Fatal("an agent's write that cannot be labeled was accepted")
	}
	if err := f.db.QueryRowContext(f.assistant(), `SELECT id FROM findings WHERE id = $1`, f.finding.String()).Scan(&got); err != nil {
		t.Errorf("an agent's read: %v", err)
	}
	if err := f.db.QueryRowContext(context.Background(), q, args...).Scan(&got); err != nil {
		t.Errorf("a person's write: %v", err)
	}
}

// A row a database trigger writes because of the agent's change is labeled
// like the change itself.
func TestViaLabel_CoversRowsWrittenByDatabaseTriggers(t *testing.T) {
	f := newLabelFixture(t)
	f.exec(`UPDATE findings SET sla_deadline = now() + interval '30 days' WHERE id = $1`, f.finding.String())
	// A tighter deadline makes a findings trigger write a timeline row.
	if _, err := f.db.ExecContext(f.assistant(), `UPDATE findings SET sla_deadline = now() + interval '3 days' WHERE id = $1 AND tenant_id = $2`,
		f.finding.String(), f.tenant.String()); err != nil {
		t.Fatal(err)
	}
	var all, labeled int
	if err := f.db.DB.QueryRowContext(context.Background(), `SELECT count(*), count(via_id) FROM finding_activities WHERE finding_id = $1`, f.finding.String()).Scan(&all, &labeled); err != nil {
		t.Fatal(err)
	}
	if all == 0 || labeled != all {
		t.Errorf("%d of %d rows written by triggers are labeled, want all of at least one", labeled, all)
	}
}

// Nobody removes, changes or invents a label, not even with SQL.
func TestViaLabel_CannotBeForgedOrRemoved(t *testing.T) {
	f := newLabelFixture(t)
	id := shared.NewID()
	if _, err := f.db.ExecContext(f.assistant(), insertActivitySQL, id.String(), f.tenant.String(), f.finding.String(), f.person.String()); err != nil {
		t.Fatal(err)
	}
	var label string
	if err := f.db.DB.QueryRowContext(context.Background(), `SELECT via_id FROM finding_activities WHERE id = $1`, id.String()).Scan(&label); err != nil {
		t.Fatal(err)
	}
	for what, q := range map[string]string{
		"remove":       `UPDATE finding_activities SET via_id = NULL WHERE id = '` + id.String() + `'`,
		"change":       `UPDATE finding_activities SET via_id = uuid_generate_v7() WHERE id = '` + id.String() + `'`,
		"rename":       `UPDATE via_labels SET name = 'someone else' WHERE id = '` + label + `'`,
		"delete":       `DELETE FROM via_labels WHERE id = '` + label + `'`,
		"invent":       `INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, via_id) VALUES ('` + f.tenant.String() + `', '` + f.finding.String() + `', 'comment_added', 'user', '` + label + `')`,
		"other tenant": `BEGIN; SELECT set_config('openctem.via_label', '` + label + `', true); INSERT INTO notifications (tenant_id, audience, notification_type, title) VALUES ('` + f.other.String() + `', 'all', 'system', 'x'); COMMIT`,
	} {
		if _, err := f.db.DB.ExecContext(context.Background(), q); err == nil {
			t.Errorf("%s: accepted", what)
		}
		_, _ = f.db.DB.ExecContext(context.Background(), `ROLLBACK`)
	}
	if got := f.via(id); got != "Desk Assistant" {
		t.Errorf("label after the attempts: %q", got)
	}
	// Deleting the person's account keeps the label, without the person.
	f.exec(`DELETE FROM users WHERE id = $1`, f.person.String())
	if got := f.via(id); got != "Desk Assistant" {
		t.Errorf("label after the account was deleted: %q", got)
	}
}

// The audit entry has the label in the part the chain covers.
func TestViaLabel_AuditEntryCarriesItAndTheChainHolds(t *testing.T) {
	f := newLabelFixture(t)
	const q = `INSERT INTO audit_logs (tenant_id, actor_id, action, resource_type, resource_id, result, severity, message, metadata)
		VALUES ($1, $2, 'finding.updated', 'finding', $3, 'success', 'low', $4, $5)`
	for _, c := range []struct {
		ctx context.Context
		msg string
	}{{f.assistant(), "agent"}, {context.Background(), "person"}} {
		if _, err := f.db.ExecContext(c.ctx, q, f.tenant.String(), f.person.String(), f.finding.String(), c.msg, `{"via":{"name":"forged"},"kept":1}`); err != nil {
			t.Fatalf("%s: %v", c.msg, err)
		}
	}
	var meta []byte
	var chained bool
	if err := f.db.DB.QueryRowContext(context.Background(), `SELECT l.metadata, c.hash = audit_log_row_hash(c.prev_hash, l) FROM audit_logs l
		JOIN audit_log_chain c ON c.audit_log_id = l.id WHERE l.tenant_id = $1 AND l.message = 'agent'`, f.tenant.String()).Scan(&meta, &chained); err != nil {
		t.Fatal(err)
	}
	var m struct {
		Kept int `json:"kept"`
		Via  struct {
			Name      string `json:"name"`
			Publisher string `json:"publisher"`
			PersonID  string `json:"person_id"`
		} `json:"via"`
	}
	if err := json.Unmarshal(meta, &m); err != nil {
		t.Fatal(err)
	}
	if m.Via.Name != "Desk Assistant" || m.Via.Publisher != "assistant.example" || m.Via.PersonID != f.person.String() || m.Kept != 1 || !chained {
		t.Errorf("audit metadata %s, chained %v", meta, chained)
	}
}

// The built-in AI agent's provenance gives the same label; a read-only
// assistance context still refuses every write first.
func TestViaLabel_AIAgentAndAssistance(t *testing.T) {
	f := newLabelFixture(t)
	ctx := aianalysis.WithProvenance(context.Background(), aianalysis.Provenance{
		TenantID: f.tenant, AIAgentID: shared.NewID(), AIAgentName: "Triage helper", RunID: shared.NewID()})
	id := shared.NewID()
	if _, err := f.db.ExecContext(ctx, insertActivitySQL, id.String(), f.tenant.String(), f.finding.String(), f.person.String()); err != nil {
		t.Fatal(err)
	}
	if got := f.via(id); got != "Triage helper" {
		t.Errorf("built-in agent's row is labeled %q", got)
	}
	if _, err := f.db.ExecContext(aianalysis.WithAssist(f.assistant()), insertActivitySQL, shared.NewID().String(), f.tenant.String(), f.finding.String(), f.person.String()); err == nil {
		t.Error("assistance wrote a row")
	}
}

// The tables an agent's query may not write outside a transaction are the
// labeled ones and those whose triggers write a labeled one. The list in
// code follows the schema.
func TestViaLabel_GuardedTablesFollowTheSchema(t *testing.T) {
	f := newLabelFixture(t)
	rows, err := f.db.DB.QueryContext(context.Background(), `
		WITH labeled AS (
			SELECT table_name::text AS t FROM information_schema.columns
			WHERE table_schema = 'public' AND column_name = 'via_id' UNION SELECT 'audit_logs')
		SELECT t FROM labeled
		UNION
		SELECT c.relname::text FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid JOIN pg_proc p ON p.oid = g.tgfoid
		 WHERE NOT g.tgisinternal AND EXISTS (SELECT 1 FROM labeled l WHERE p.prosrc ~* ('insert\s+into\s+(public\.)?' || l.t || '\M'))`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	want := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		want[n] = true
		if !labelGuarded[n] {
			t.Errorf("%s is or writes a labeled table but is not in labelGuarded", n)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for n := range labelGuarded {
		if !want[n] {
			t.Errorf("labelGuarded lists %s, which neither is nor writes a labeled table", n)
		}
	}
}
