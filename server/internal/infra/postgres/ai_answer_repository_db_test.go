package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// What the list of one's own AI questions costs (docs/specs/ai-question-results.md):
// 20,000 findings and 10,000 questions in two organizations, 5,000 of one person. It reads the
// person's own questions and their findings, never a whole table.
func TestAIQuestions_WhatTheListReads(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	mine, other := seedTestTenant(ctx, t, sqlDB), seedTestTenant(ctx, t, sqlDB)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := sqlDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	people := make([]shared.ID, 10)
	for i := range people {
		people[i] = shared.NewID()
		exec(`INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@example.com', 'q')`, people[i].String())
	}
	t.Cleanup(func() {
		for _, p := range people {
			_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, p.String())
		}
	})
	for i, tn := range []shared.ID{mine, other} {
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type) SELECT gen_random_uuid(), $1, 'q' || g || '.example.com', 'domain' FROM generate_series(1, 200) g`, tn.String())
		exec(`WITH a AS (SELECT id, row_number() OVER () AS n FROM assets WHERE tenant_id = $1::uuid)
			INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT gen_random_uuid(), $1::uuid, a.id, 'sca', 'q', 'm' || g, 'high', $1::text || g::text, 'new' FROM generate_series(1, 10000) g JOIN a ON a.n = 1 + g % 200`, tn.String())
		// 5,000 questions, 1,000 of each of five people.
		exec(`WITH f AS (SELECT id, row_number() OVER (ORDER BY id) AS n FROM findings WHERE tenant_id = $1::uuid ORDER BY id LIMIT 5000)
			INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, status, lane, connection, requested_at, completed_at, severity_assessment, metadata)
			SELECT gen_random_uuid(), $1::uuid, f.id, 'manual', CASE WHEN n % 50 = 0 THEN 'pending' ELSE 'completed' END, 1, 'test:' || $1::text, now(), now(),
			       CASE WHEN n % 10 = 1 THEN 'low' ELSE 'high' END, '{"answer":"{\"verdict\":\"real\"}"}' FROM f`, tn.String())
		for k := range 5 {
			exec(`INSERT INTO ai_triage_waiters (run_id, tenant_id, user_id, lane)
				SELECT id, tenant_id, $2, 1 FROM (SELECT id, tenant_id, row_number() OVER (ORDER BY id) AS n FROM ai_triage_results WHERE tenant_id = $1) r WHERE n % 5 = $3`,
				tn.String(), people[5*i+k].String(), k)
		}
	}
	// The first person asked about everything: 5,000 questions of their own.
	exec(`INSERT INTO ai_triage_waiters (run_id, tenant_id, user_id, lane) SELECT id, tenant_id, $2, 1 FROM ai_triage_results WHERE tenant_id = $1 ON CONFLICT DO NOTHING`,
		mine.String(), people[0].String())
	owner := testdb.OpenMigrator(t)
	for _, tbl := range []string{"assets", "findings", "ai_triage_results", "ai_triage_waiters", "ai_answer_looks", "finding_status_approvals"} {
		if _, err := owner.ExecContext(ctx, `ANALYZE `+tbl); err != nil {
			t.Fatal(err)
		}
	}
	who := people[0]
	exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) SELECT $2::uuid, tenant_id, id FROM assets WHERE tenant_id = $1`, mine.String(), who.String())
	scope := &shared.DataScope{UserID: who, TenantID: mine}
	seen := shared.WithFindingViewer(ctx, shared.FindingViewer{UserID: who})
	visible, args := aiAnswerVisibleCond(seen, "f", "$1", scope, []any{mine.String(), who.String(), time.Now().AddDate(0, 0, -30), "", 20, 0, ""})
	rows, err := sqlDB.QueryContext(ctx, `EXPLAIN (ANALYZE, BUFFERS) `+aiQuestionsSQL(visible), args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	t.Log(plan.String())
	for _, whole := range []string{"Seq Scan on findings", "Seq Scan on ai_triage_results"} {
		if strings.Contains(plan.String(), whole) {
			t.Errorf("it reads a whole table: %s", whole)
		}
	}
	store := NewAIAnswers(&DB{DB: sqlDB})
	began := time.Now()
	list, c, err := store.Questions(seen, mine, who, scope, aitriage.QuestionFilter{Since: time.Now().AddDate(0, 0, -30), Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(began)
	// Which findings were asked about is random, so the number is counted beside.
	var want int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(DISTINCT r.id) FROM ai_triage_results r JOIN ai_triage_waiters w ON w.run_id = r.id AND w.user_id = $2
		JOIN findings f ON f.id = r.finding_id JOIN assets a ON a.id = f.asset_id
		WHERE r.tenant_id = $1 AND a.name = 'q7.example.com'`, mine.String(), who.String()).Scan(&want); err != nil || want == 0 {
		t.Fatalf("questions about q7: %d %v", want, err)
	}
	found, n, err := store.Questions(seen, mine, who, scope, aitriage.QuestionFilter{Since: time.Now().AddDate(0, 0, -30), Search: "Q7.EXAMPLE", Limit: want, Offset: want - 1})
	if err != nil {
		t.Fatal(err)
	}
	if n.Of("") != want || len(found) != 1 {
		t.Fatalf("the search found %+v, want %d; on the last page %d", n, want, len(found))
	}
	t.Logf("%d of %+v in %s", len(list), c, took)
	if len(list) != 20 || c.Of("") != 5000 {
		t.Fatalf("%d entries of %+v", len(list), c)
	}
	if took > 2*time.Second {
		t.Fatalf("the list took %s", took)
	}
}
