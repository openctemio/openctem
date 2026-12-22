package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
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
		if _, err := f.db.ExecContext(c.ctx, q, f.tenant.String(), f.person.String(), f.finding.String(), c.msg, `{"via_label":{"name":"forged"},"via":"review_queue"}`); err != nil {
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
		// How the change was made: another fact, kept beside the label.
		Via   string `json:"via"`
		Label struct {
			Name      string `json:"name"`
			Publisher string `json:"publisher"`
			PersonID  string `json:"person_id"`
		} `json:"via_label"`
	}
	if err := json.Unmarshal(meta, &m); err != nil {
		t.Fatal(err)
	}
	if m.Label.Name != "Desk Assistant" || m.Label.Publisher != "assistant.example" || m.Label.PersonID != f.person.String() || m.Via != "review_queue" || !chained {
		t.Errorf("audit metadata %s, chained %v", meta, chained)
	}
}

// The label never takes the place of something the writer recorded, and an
// entry of a person never looks labeled.
func TestViaLabel_AuditEntryLosesNothing(t *testing.T) {
	f := newLabelFixture(t)
	person := context.Background()
	for name, c := range map[string]struct {
		ctx     context.Context
		meta    any
		want    string // the metadata without the label
		labeled bool
	}{
		"agent, other facts":      {f.assistant(), `{"via":"review_queue","n":1}`, `{"via":"review_queue","n":1}`, true},
		"agent, the label's key":  {f.assistant(), `{"via_label":{"name":"given"},"n":1}`, `{"via_label_given":{"name":"given"},"n":1}`, true},
		"agent, both keys":        {f.assistant(), `{"via_label":"a","via_label_given":"b"}`, `{"via_label_given":"b","via_label_given_given":"a"}`, true},
		"agent, a null value":     {f.assistant(), `{"via_label":null}`, `{"via_label_given":null}`, true},
		"agent, no metadata":      {f.assistant(), nil, `{}`, true},
		"agent, JSON null":        {f.assistant(), `null`, `{}`, true},
		"agent, not an object":    {f.assistant(), `["x"]`, `{"metadata_given":["x"]}`, true},
		"person, other facts":     {person, `{"via":"review_queue"}`, `{"via":"review_queue"}`, false},
		"person, the label's key": {person, `{"via_label":{"name":"Desk Assistant"}}`, `{"via_label_given":{"name":"Desk Assistant"}}`, false},
	} {
		var id string
		if _, err := f.db.ExecContext(c.ctx, `INSERT INTO audit_logs (tenant_id, action, resource_type, resource_id, message, metadata)
			VALUES ($1, 'finding.updated', 'finding', $2, $3, $4)`, f.tenant.String(), f.finding.String(), name, c.meta); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var kept, label string
		var same, chained bool
		if err := f.db.DB.QueryRowContext(person, `SELECT l.id, (l.metadata - 'via_label')::text, COALESCE(l.metadata->'via_label'->>'name', ''),
				l.metadata - 'via_label' = $3::jsonb, c.hash = audit_log_row_hash(c.prev_hash, l)
			FROM audit_logs l JOIN audit_log_chain c ON c.audit_log_id = l.id WHERE l.tenant_id = $1 AND l.message = $2`,
			f.tenant.String(), name, c.want).Scan(&id, &kept, &label, &same, &chained); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !same || (label == "Desk Assistant") != c.labeled || !chained {
			t.Errorf("%s: kept %s, want %s; label %q, want one: %v; chained %v", name, kept, c.want, label, c.labeled, chained)
		}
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

// A statement that writes and returns rows carries the label through WriteRow
// and WriteRows, and writes nothing when the caller does not finish it.
func TestViaLabel_WritesThatReturnRows(t *testing.T) {
	f := newLabelFixture(t)
	args := func(id shared.ID) []any {
		return []any{id.String(), f.tenant.String(), f.finding.String(), f.person.String()}
	}
	q := insertActivitySQL + ` RETURNING id`
	for who, c := range map[string]struct {
		ctx  context.Context
		want string
	}{"assistant": {f.assistant(), "Desk Assistant"}, "person": {context.Background(), ""}} {
		one, many := shared.NewID(), shared.NewID()
		var got string
		if err := f.db.WriteRow(c.ctx, q, args(one)...).Scan(&got); err != nil || got != one.String() {
			t.Fatalf("%s: WriteRow %q, %v", who, got, err)
		}
		rows, err := f.db.WriteRows(c.ctx, q, args(many)...)
		if err != nil {
			t.Fatalf("%s: WriteRows: %v", who, err)
		}
		n := 0
		for rows.Next() {
			n++
		}
		if err := rows.Err(); err != nil || n != 1 {
			t.Fatalf("%s: %d rows, %v", who, n, err)
		}
		_ = rows.Close()
		if a, b := f.via(one), f.via(many); a != c.want || b != c.want {
			t.Errorf("%s: labels %q and %q, want %q", who, a, b, c.want)
		}
		if err := f.db.WriteRow(c.ctx, `UPDATE findings SET title = title WHERE id = $1 RETURNING id`, shared.NewID().String()).Scan(&got); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("%s: no row: %v, want sql.ErrNoRows", who, err)
		}
	}
	lost := shared.NewID()
	rows, err := f.db.WriteRows(f.assistant(), q, args(lost)...)
	if err != nil {
		t.Fatal(err)
	}
	_ = rows.Close()
	var n int
	if err := f.db.DB.QueryRowContext(context.Background(), `SELECT count(*) FROM finding_activities WHERE id = $1`, lost.String()).Scan(&n); err != nil || n != 0 {
		t.Errorf("a statement closed without Err left %d rows (%v)", n, err)
	}
}

// Two writes that went through the pool: the notice of an assistant's action
// and the promotion of findings by an import with an API key. Both work and
// what they write is labeled.
func TestViaLabel_RealPathsThatReturnRows(t *testing.T) {
	f := newLabelFixture(t)
	repo := NewNotificationRepository(f.db)
	for range 2 { // the second is folded into the first
		n := notification.NewNotification(notification.NotificationParams{TenantID: f.tenant, Audience: notification.AudienceUser, AudienceID: &f.person,
			NotificationType: "finding_comment", Title: "New comment", ResourceType: "finding", ResourceID: &f.finding})
		if _, err := repo.CreateCoalesced(f.assistant(), n); err != nil {
			t.Fatalf("notice of an assistant's action: %v", err)
		}
	}
	var notices, labeled int
	if err := f.db.DB.QueryRowContext(context.Background(), `SELECT count(*), count(via_id) FROM notifications WHERE tenant_id = $1`,
		f.tenant.String()).Scan(&notices, &labeled); err != nil || notices != 1 || labeled != 1 {
		t.Errorf("%d notices, %d labeled (%v); want 1 and 1", notices, labeled, err)
	}
	// An import with an API key sees a finding on the default branch that only
	// a feature branch had.
	ctx := context.Background()
	b := newBranchOnlyFixture(ctx, t)
	bdb := &DB{DB: b.db}
	findings := NewFindingRepository(bdb)
	id, fp := b.finding(ctx, t, b.tenant, b.repo, &b.feature)
	key := vialabel.With(ctx, vialabel.APIKey(b.tenant, nil, shared.NewID().String(), "nightly import"))
	if err := findings.UpsertBranchOccurrences(key, b.tenant, []vulnerability.BranchOccurrenceUpsert{{Fingerprint: fp, BranchID: b.main, ScanID: "s1"}}); err != nil {
		t.Fatal(err)
	}
	ids, err := findings.PromoteBranchOnlyByFingerprints(key, b.tenant, []string{fp})
	if err != nil || len(ids) != 1 || ids[0] != id || b.branchOnly(ctx, t, id) {
		t.Errorf("promotion by an API key's import: %v, %v", ids, err)
	}
	var all int
	if err := b.db.QueryRowContext(ctx, `SELECT count(*), count(via_id) FROM finding_activities WHERE finding_id = $1`,
		id.String()).Scan(&all, &labeled); err != nil || labeled != all {
		t.Errorf("%d of %d timeline rows of the promotion are labeled (%v)", labeled, all, err)
	}
	// The same call on the pool is refused, not written without a label.
	if err := bdb.QueryRowContext(key, `SELECT promote_branch_only_findings($1, $2)`, b.tenant.String(), "{}").Scan(new(string)); err == nil || errors.Is(err, sql.ErrNoRows) {
		t.Errorf("a function that writes was called on the pool: %v", err)
	}
}
