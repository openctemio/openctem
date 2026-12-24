package postgres

import (
	"cmp"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// The triggers that read old and new rows of a whole statement
// (batch_triggers_without_row_matching): their cost does not depend on what
// the connection did before, and what they record did not change.

const (
	batchTenant  = "00000000-0000-4000-8000-0000000000aa"
	batchTrigger = "../../../migrations/*_batch_triggers_without_row_matching.%s.sql"
)

// batchTriggerDB opens and fills a private database: 40 assets, the first 10 with
// three branches each, n findings, their evidence, some branch occurrences,
// and threat alerts for half of the 30 CVEs.
func batchTriggerDB(t *testing.T, prefix string, n int) *sql.DB {
	t.Helper()
	db := testdb.PrivateDatabase(t, prefix, "../../../migrations")
	db.SetMaxOpenConns(1) // one connection keeps its plans and settings
	for _, q := range []string{
		`SET session_replication_role = replica`,
		`INSERT INTO tenants (id, name, slug) VALUES ('` + batchTenant + `', 'batch', 'batch')`,
		`INSERT INTO assets (id, tenant_id, name, asset_type)
		 SELECT md5('a' || g)::uuid, '` + batchTenant + `', 'batch-' || g, 'repository' FROM generate_series(1, 40) g`,
		`INSERT INTO asset_repositories (asset_id) SELECT md5('a' || g)::uuid FROM generate_series(1, 10) g`,
		`INSERT INTO repository_branches (id, repository_id, name)
		 SELECT md5('b' || g)::uuid, md5('a' || (1 + g % 10))::uuid, 'branch-' || g FROM generate_series(1, 30) g`,
		fmt.Sprintf(`INSERT INTO findings (id, tenant_id, asset_id, branch_id, cve_id, source, tool_name, message, severity, status, branch_only, fingerprint)
		 SELECT md5('f' || g)::uuid, '`+batchTenant+`', CASE WHEN g %% 17 > 0 THEN md5('a' || (1 + g %% 40))::uuid END,
		        CASE WHEN g %% 3 > 0 THEN md5('b' || (1 + g %% 30))::uuid END,
		        CASE WHEN g %% 4 > 0 THEN 'CVE-2098-' || (1000 + g %% 30) END, 'sast', 'batch', 'm',
		        (ARRAY['critical','high','medium','low'])[1 + g %% 4], (ARRAY['new','confirmed','in_progress'])[1 + g %% 3], g %% 5 = 0, 'batch-' || g
		 FROM generate_series(1, %d) g`, n),
		`INSERT INTO finding_branch_occurrences (id, tenant_id, finding_id, branch_id, status)
		 SELECT md5('o' || id)::uuid, tenant_id, id, md5('b' || (1 + abs(hashtext(id::text)) % 30))::uuid, 'open'
		 FROM findings WHERE hashtext(id::text) % 10 <> 0`,
		`INSERT INTO finding_evidence (id, tenant_id, finding_id, origin, kind, content, content_sha256)
		 SELECT md5('e' || id)::uuid, tenant_id, id, 'detection', 'http', '{}', 'x' FROM findings`,
		`INSERT INTO threat_alerts (id, tenant_id, vuln_id, level, tier, ets)
		 SELECT md5('t' || g)::uuid, '` + batchTenant + `', 'CVE-2098-' || (1000 + 2 * g), 'digest', 'confirmed', 10 FROM generate_series(0, 14) g`,
		`INSERT INTO threat_alert_assets (tenant_id, alert_id, asset_id, match_kind, finding_id)
		 SELECT DISTINCT ON (asset_id) tenant_id, md5('t' || (abs(hashtext(id::text)) % 15))::uuid, asset_id, 'confirmed', id
		 FROM findings WHERE asset_id IS NOT NULL ORDER BY asset_id, id`,
		`SET session_replication_role = origin`,
		`ANALYZE`,
	} {
		if _, err := db.ExecContext(context.Background(), q); err != nil {
			t.Fatalf("%.70s: %v", q, err)
		}
	}
	return db
}

func batchTriggerFunctions(t *testing.T, direction string) string {
	t.Helper()
	files, err := filepath.Glob(fmt.Sprintf(batchTrigger, direction))
	if err != nil || len(files) != 1 {
		t.Fatalf("migration %s: %v (%v)", direction, files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Updating many rows costs the same on a connection that updated a single row
// before as on a fresh one: the plan a connection keeps for a trigger's query
// must not decide between one pass and comparing every pair of rows. Judged by
// the rows the plans handle, not by the clock: a busy machine is slow with any
// plan.
func TestBatchTriggersCostAfterASmallUpdate_DB(t *testing.T) {
	const rows = 5000
	db := batchTriggerDB(t, "batch_trig", rows)
	plans := watchPlans(t, db)
	// Autovacuum between the two updates below makes PostgreSQL plan again, for
	// all rows: a trigger that compares pairs would not be seen in that run.
	for _, table := range []string{"findings", "finding_branch_occurrences", "finding_evidence"} {
		mustExec(t, db, `ALTER TABLE `+table+` SET (autovacuum_enabled = false)`)
	}
	// Each writes one column nothing else reacts to, so the work is the triggers'.
	updates := []struct{ table, update string }{
		{"findings", `UPDATE findings SET sla_status = CASE sla_status WHEN 'overdue' THEN 'on_track' ELSE 'overdue' END`},
		{"finding_branch_occurrences", `UPDATE finding_branch_occurrences SET status = 'open'`},
		{"finding_evidence", `UPDATE finding_evidence SET captured_at = now()`},
	}
	// most is the largest number of rows one step of a plan handled in the
	// update of the whole table, after a one-row update in the same transaction.
	// setup runs first in that transaction.
	most := func(t *testing.T, table, update, setup string) (int64, string) {
		t.Helper()
		ctx := context.Background()
		mustExec(t, db, `DISCARD PLANS`)
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if setup != "" {
			if _, err := tx.ExecContext(ctx, setup); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tx.ExecContext(ctx, update+` WHERE id = (SELECT min(id::text)::uuid FROM `+table+`)`); err != nil {
			t.Fatal(err)
		}
		plans.reset()
		if _, err := tx.ExecContext(ctx, update); err != nil {
			t.Fatal(err)
		}
		return plans.most(t)
	}
	// Every step handles each old and new row a few times at most. Comparing
	// every pair is rows*rows, 5,000 times rows.
	const limit = 20 * rows
	for _, u := range updates {
		t.Run(u.table, func(t *testing.T) {
			n, step := most(t, u.table, u.update, "")
			t.Logf("at most %d rows in one step: %s", n, step)
			if n > limit {
				t.Errorf("one step of a trigger's plan handled %d rows for an update of %d (limit %d): %s", n, rows, limit, step)
			}
		})
	}
	// The former functions joined old rows to new ones: the measure sees it.
	// Only this step takes the merge and hash joins from the planner: a merge
	// join of all rows compares no pairs.
	t.Run("sees every pair compared", func(t *testing.T) {
		n, step := most(t, updates[1].table, updates[1].update, batchTriggerFunctions(t, "down")+`
			; SET LOCAL enable_mergejoin = off; SET LOCAL enable_hashjoin = off`)
		t.Logf("at most %d rows in one step: %s", n, step)
		if n <= limit {
			t.Errorf("the former functions handled only %d rows in one step: the test no longer sees pairs being compared", n)
		}
	})
}

// planLog collects the plans of every statement a connection runs, those
// inside triggers too.
type planLog struct {
	mu    sync.Mutex
	plans []string
}

// watchPlans has db report its plans. db must keep one connection. Loading
// auto_explain needs a superuser, which a private test database has in CI.
func watchPlans(t *testing.T, db *sql.DB) *planLog {
	t.Helper()
	l := &planLog{}
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Raw(func(c any) error {
		pq.SetNoticeHandler(c.(driver.Conn), func(n *pq.Error) {
			if _, plan, ok := strings.Cut(n.Message, "plan:"); ok {
				l.mu.Lock()
				defer l.mu.Unlock()
				l.plans = append(l.plans, plan)
			}
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil { // back to the pool, which keeps it
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), `LOAD 'auto_explain'`); err != nil {
		testdb.Skipf(t, "cannot load auto_explain (needs a superuser): %v", err)
	}
	for _, q := range []string{
		`SET auto_explain.log_level = 'notice'`, `SET auto_explain.log_format = 'json'`, `SET auto_explain.log_analyze = on`,
		`SET auto_explain.log_timing = off`, `SET auto_explain.log_nested_statements = on`, `SET auto_explain.log_min_duration = 0`,
	} {
		mustExec(t, db, q)
	}
	return l
}

func (l *planLog) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.plans = nil
}

type planNode struct {
	Type     string     `json:"Node Type"`
	Relation string     `json:"Relation Name"`
	Rows     float64    `json:"Actual Rows"`
	Loops    float64    `json:"Actual Loops"`
	Filtered float64    `json:"Rows Removed by Filter"`
	Unjoined float64    `json:"Rows Removed by Join Filter"`
	Alias    string     `json:"Alias"`
	Plans    []planNode `json:"Plans"`
}

// most returns the largest number of rows one step handled, and that step.
func (l *planLog) most(t *testing.T) (int64, string) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var worst float64
	var step string
	stores := 0
	var walk func(query string, n planNode)
	walk = func(query string, n planNode) {
		if n.Type == "Named Tuplestore Scan" { // old or new rows of a statement
			stores++
		}
		if handled := (n.Rows + n.Filtered + n.Unjoined) * n.Loops; handled > worst {
			worst, step = handled, fmt.Sprintf("%s %s in %.80s", n.Type, cmp.Or(n.Relation, n.Alias), strings.Join(strings.Fields(query), " "))
		}
		for _, c := range n.Plans {
			walk(query, c)
		}
	}
	for _, raw := range l.plans {
		var p struct {
			Query string `json:"Query Text"`
			Plan  planNode
		}
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			t.Fatalf("read a plan: %v\n%.300s", err, raw)
		}
		walk(p.Query, p.Plan)
	}
	if stores == 0 {
		t.Fatalf("%d plans, none reads the old or new rows of a statement: the triggers were not seen", len(l.plans))
	}
	return int64(worst), step
}

// The rewritten triggers record exactly what the former ones did: the same
// updates of random rows and columns, run with both, mark the same assets,
// queue the same alerts, count the same branches and bump the same findings.
func TestBatchTriggersRecordTheSame_DB(t *testing.T) {
	db := batchTriggerDB(t, "batch_same", 600)
	former, current := batchTriggerFunctions(t, "down"), batchTriggerFunctions(t, "up")
	ctx := context.Background()

	// pick is a stable random number of a row, a round and a purpose.
	pick := func(round int, what string, mod int) string {
		return fmt.Sprintf("(abs(hashtext(id::text || '/%d/%s')) %% %d)", round, what, mod)
	}
	updates := func(round int) []string {
		some := []int{1, 2, 10, 60}[round%4] // every row, half, a tenth, a few
		where := " WHERE " + pick(round, "row", some) + " = 0"
		set := map[int]string{
			0: "status = (ARRAY['new','confirmed','resolved','in_progress'])[1 + " + pick(round, "status", 4) + "]",
			1: "asset_id = CASE WHEN " + pick(round, "null", 9) + " > 0 THEN md5('a' || (1 + " + pick(round, "asset", 40) + "))::uuid END",
			2: "branch_only = " + pick(round, "only", 2) + " = 0",
			3: "branch_id = CASE WHEN " + pick(round, "nb", 4) + " > 0 THEN md5('b' || (1 + " + pick(round, "branch", 30) + "))::uuid END",
			4: "severity = (ARRAY['critical','high','medium','low'])[1 + " + pick(round, "sev", 4) + "]",
			5: "epss_score = CASE WHEN " + pick(round, "epss", 3) + " > 0 THEN 0." + fmt.Sprint(1+round%9) + " END, practice = practice",
			6: "title = 'only a title'", // nothing any of them watches
			7: "status = (ARRAY['new','resolved'])[1 + " + pick(round, "s2", 2) + "], branch_only = " + pick(round, "o2", 3) + " = 0, " +
				"asset_id = md5('a' || (1 + " + pick(round, "a2", 40) + "))::uuid",
		}[round%8]
		return []string{
			"UPDATE findings SET " + set + where,
			"UPDATE finding_branch_occurrences SET status = (ARRAY['open','resolved'])[1 + " + pick(round, "occ", 2) + "], branch_id = md5('b' || (1 + " + pick(round, "ob", 30) + "))::uuid" + where,
			"UPDATE finding_evidence SET role = (ARRAY['proof','supporting'])[1 + " + pick(round, "role", 2) + "], position = " + pick(round, "pos", 3) + ", captured_at = now()" + where,
		}
	}
	// record runs one update with the given functions and returns what they
	// recorded; keep leaves the update in place for the next round.
	record := func(functions, update string, keep bool) string {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		for _, q := range []string{
			functions,
			`SET LOCAL session_replication_role = replica`,
			`DELETE FROM dash_dirty_assets`, `DELETE FROM threat_alert_queue`,
			`UPDATE repository_branches SET findings_total = -1`,
			`SET LOCAL session_replication_role = origin`,
			update,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				t.Fatalf("%.200s: %v", q, err)
			}
		}
		var got string
		if err := tx.QueryRowContext(ctx, `SELECT
			'assets ' || COALESCE((SELECT string_agg(asset_id::text || ':' || reasons, ',' ORDER BY asset_id, reasons) FROM dash_dirty_assets), '') ||
			' alerts ' || COALESCE((SELECT string_agg(vuln_id, ',' ORDER BY vuln_id) FROM threat_alert_queue), '') ||
			' branches ' || COALESCE((SELECT string_agg(id::text || ':' || findings_total || '/' || findings_critical, ',' ORDER BY id)
				FROM repository_branches WHERE findings_total >= 0), '') ||
			' versions ' || (SELECT md5(string_agg(evidence_version::text, ',' ORDER BY id)) FROM findings)`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if keep {
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		return got
	}
	seen := map[string]bool{}
	for round := range 48 {
		for i, u := range updates(round) {
			want := record(former, u, false)
			got := record(current, u, true)
			if got != want {
				t.Fatalf("round %d, update %d: the triggers record something else\n%s\nformer:  %.600s\ncurrent: %.600s", round, i, u, want, got)
			}
			for _, part := range []string{"assets 0", "assets 1", "alerts CVE", "branches 0", "branches 1"} {
				seen[part] = seen[part] || strings.Contains(got, part)
			}
			seen[got] = true
		}
	}
	if !seen["alerts CVE"] || len(seen) < 60 {
		t.Fatalf("the random updates recorded too little to compare: %d different results", len(seen))
	}
}

// pairwiseBatchTriggers may join old and new rows: their tables hold a few
// rows per organization, written one at a time.
var pairwiseBatchTriggers = map[string]bool{
	"scoring_rules_changed":        true, // priority_override_rules
	"scoring_sla_policies_changed": true, // sla_policies
}

// A trigger that reads both sides of a statement must not join them: the
// plan a connection keeps may then compare every pair of rows.
func TestBatchTriggersDoNotJoinTheirRows_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "batch_join", "../../../migrations")
	rows, err := db.QueryContext(context.Background(), `
		SELECT DISTINCT p.proname, p.prosrc ~* ('\mjoin\s+(' || t.tgoldtable || '|' || t.tgnewtable || ')\M')
		FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
		WHERE NOT t.tgisinternal AND t.tgoldtable IS NOT NULL AND t.tgnewtable IS NOT NULL`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var name string
		var joins bool
		if err := rows.Scan(&name, &joins); err != nil {
			t.Fatal(err)
		}
		n++
		if joins && !pairwiseBatchTriggers[name] {
			t.Errorf("%s joins the old and new rows of a statement; read both sides once instead (docs/development/migrations.md, \"Statement triggers\")", name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if n < 5 {
		t.Fatalf("found %d triggers with old and new rows: the check is broken", n)
	}
}
