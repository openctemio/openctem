package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// TestAIWorkQueue_NeverReadsTheWholeQueue counts the rows a claim, a place in
// line and the look for work read of 5,000 waiting runs of 20 organizations,
// with every kind of statistics the planner can meet: a queue is filled by an
// import, long before the next ANALYZE. It counts rows, not time.
func TestAIWorkQueue_NeverReadsTheWholeQueue(t *testing.T) {
	const (
		orgs, waiting = 20, 5000
		done          = `INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, lane, connection, due_at, started_at, completed_at)
			SELECT f.tenant_id, f.id, 'manual', 'completed', 1, 'platform', now(), now(), now() FROM findings f`
		fill = `INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, lane, connection, due_at, requested_at, requested_by)
			SELECT md5('t' || i % 20)::uuid, md5('f' || i)::uuid, 'manual', 'pending', i % 3 + 1, 'platform', now(), now() - i * interval '1 second',
			       CASE WHEN i % 3 < 2 THEN md5('u' || i % 100)::uuid END FROM generate_series(1, 5000) i`
		analyze = `ANALYZE ai_triage_results`
	)
	for _, tc := range []struct {
		name  string
		setup []string
	}{
		{"never analyzed", []string{done, fill}},
		{"analyzed before the import", []string{done, analyze, fill}},
		{"analyzed while everything was put off", []string{
			done, fill, `UPDATE ai_triage_results SET due_at = now() + interval '1 hour' WHERE status = 'pending'`,
			analyze, `UPDATE ai_triage_results SET due_at = now() WHERE status = 'pending'`,
			// The two updates leave old versions of every row, and reading passes
			// over them: without this a place in line reads 1,027 rows, with it 497.
			// The statistics stay. Without it only the place is over the limit, so a
			// VACUUM that is far behind costs little.
			`VACUUM ai_triage_results`,
		}},
		{"analyzed", []string{done, fill, analyze}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			db := testdb.PrivateDatabase(t, "aiqueue", "../../../migrations")
			db.SetMaxOpenConns(1) // the counters are those of one session
			exec := func(q string) {
				t.Helper()
				if _, err := db.ExecContext(ctx, q); err != nil {
					t.Fatalf("%v\n%s", err, q)
				}
			}
			for _, s := range append([]string{
				`ALTER TABLE ai_triage_results SET (autovacuum_enabled = false)`,
				`INSERT INTO tenants (id, name, slug) SELECT md5('t' || i)::uuid, 'reads-' || i, 'reads-' || i FROM generate_series(0, 19) i`,
				`INSERT INTO users (id, email, name) SELECT md5('u' || i)::uuid, 'reads-' || i || '@example.com', 'r' FROM generate_series(0, 99) i`,
				`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality)
					SELECT md5('a' || i)::uuid, md5('t' || i)::uuid, 'reads-' || i || '.example.com', 'domain', 'public', 'high' FROM generate_series(0, 19) i`,
				`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
					SELECT md5('f' || i)::uuid, md5('t' || i % 20)::uuid, md5('a' || i % 20)::uuid, 'dast', 'reads', 'm', 'high', 'reads-' || i, 'new' FROM generate_series(1, 5000) i`,
			}, tc.setup...) {
				exec(s)
			}
			count := func() int { return aiRowsRead(ctx, t, db) }
			var tenant, finding string // automatic, so behind two lanes
			if err := db.QueryRowContext(ctx, `SELECT tenant_id::text, finding_id::text FROM ai_triage_results
				WHERE status = 'pending' AND lane = 3 ORDER BY requested_at DESC LIMIT 1`).Scan(&tenant, &finding); err != nil {
				t.Fatal(err)
			}
			q := NewAIWorkQueue(&DB{DB: db})
			for _, step := range []struct {
				what string
				do   func()
			}{
				{"a claim", func() {
					if runs, err := q.Claim(ctx, "platform", 1); err != nil || len(runs) != 1 {
						t.Errorf("claimed %d, %v", len(runs), err)
					}
				}},
				{"a place in line", func() {
					p, err := q.Place(ctx, shared.MustIDFromString(tenant), shared.MustIDFromString(finding), 101)
					if err != nil || p.Ahead == 0 || p.Others < 101 {
						t.Errorf("place %+v, %v", p, err)
					}
				}},
				{"the look for work", func() {
					if c, err := q.Connections(ctx); err != nil || len(c) != 1 || len(c[0].Tenants) != orgs {
						t.Errorf("connections %v, %v", c, err)
					}
				}},
			} {
				before := count()
				step.do()
				n := count() - before
				t.Logf("%s: %d rows read of %d waiting", step.what, n, waiting)
				// The organizations in three lanes, and the runs of one of them.
				if n < orgs || n > waiting/5 {
					t.Errorf("%s: %d rows read of %d waiting, want at most %d", step.what, n, waiting, waiting/5)
				}
			}
		})
	}
}

// aiRowsRead is how many rows and index entries of ai_triage_results were read so far.
func aiRowsRead(ctx context.Context, t *testing.T, db *sql.DB) (n int) {
	t.Helper()
	if _, err := db.ExecContext(ctx, `SELECT pg_stat_force_next_flush()`); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		SELECT (SELECT sum(i.idx_tup_read) FROM pg_stat_user_indexes i WHERE i.relname = 'ai_triage_results') + s.seq_tup_read
		FROM pg_stat_user_tables s WHERE s.relname = 'ai_triage_results'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestAIWorkQueue_WhatOthersHaveWaiting: a run behind an earlier lane, with
// 2,000 organizations of one run each there, or one organization of 50,000. What
// goes first is counted to 101 and no further, before and after an ANALYZE.
func TestAIWorkQueue_WhatOthersHaveWaiting(t *testing.T) {
	const most = 101
	for _, tc := range []struct {
		name       string
		orgs, runs int
	}{
		{"2,000 organizations of one run", 2000, 2000},
		{"one organization of 50,000 runs", 1, 50000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			db := testdb.PrivateDatabase(t, "aiqueue", "../../../migrations")
			db.SetMaxOpenConns(1) // the counters are those of one session
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := db.ExecContext(ctx, q, args...); err != nil {
					t.Fatalf("%v\n%s", err, q)
				}
			}
			// Organization 0 asks; its only run is an automatic one.
			exec(`ALTER TABLE ai_triage_results SET (autovacuum_enabled = false)`)
			exec(`INSERT INTO tenants (id, name, slug) SELECT md5('t' || i)::uuid, 'reads-' || i, 'reads-' || i FROM generate_series(0, $1::int) i`, tc.orgs)
			exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality)
				SELECT md5('a' || i)::uuid, md5('t' || i)::uuid, 'reads-' || i || '.example.com', 'domain', 'public', 'high' FROM generate_series(0, $1::int) i`, tc.orgs)
			exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
				SELECT md5('f' || i)::uuid, md5('t' || o)::uuid, md5('a' || o)::uuid, 'dast', 'reads', 'm', 'high', 'reads-' || i, 'new'
				FROM (SELECT i, CASE WHEN i = 0 THEN 0 ELSE i % $1::int + 1 END AS o FROM generate_series(0, $2::int) i) x`, tc.orgs, tc.runs)
			exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, lane, connection, due_at, started_at, completed_at)
				SELECT f.tenant_id, f.id, 'manual', 'completed', 1, 'platform', now(), now(), now() FROM findings f`)
			exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, lane, connection, due_at, requested_at)
				SELECT f.tenant_id, f.id, 'manual', 'pending', CASE WHEN f.fingerprint = 'reads-0' THEN 3 ELSE 1 END, 'platform', now(), now() FROM findings f`)
			var tenant, finding string
			if err := db.QueryRowContext(ctx, `SELECT tenant_id::text, id::text FROM findings WHERE fingerprint = 'reads-0'`).Scan(&tenant, &finding); err != nil {
				t.Fatal(err)
			}
			q := NewAIWorkQueue(&DB{DB: db})
			for _, statistics := range []string{"none", "fresh"} {
				if statistics == "fresh" {
					exec(`ANALYZE ai_triage_results`)
				}
				all, err := q.aiQueueLanes(ctx, "platform")
				if err != nil || len(all) != tc.orgs+1 {
					t.Fatalf("%d organizations, %v", len(all), err)
				}
				var others []aitriage.Waiting
				for _, w := range all {
					if w.Lane == aitriage.LanePress {
						others = append(others, w)
					}
				}
				before := aiRowsRead(ctx, t, db)
				n, err := q.aiRunsOf(ctx, "platform", others, most)
				read := aiRowsRead(ctx, t, db) - before
				if err != nil || n != most || read != most {
					t.Errorf("statistics %s: counted %d with %d rows read, %v; want %d with as many", statistics, n, read, err, most)
				}
				before = aiRowsRead(ctx, t, db)
				began := time.Now()
				p, err := q.Place(ctx, shared.MustIDFromString(tenant), shared.MustIDFromString(finding), most)
				took := time.Since(began)
				read = aiRowsRead(ctx, t, db) - before
				t.Logf("statistics %s: a place in line reads %d rows of %d waiting in %s", statistics, read, tc.runs+1, took)
				if err != nil || p.Ahead != 0 || p.Others < min(tc.runs, aitriage.MaxWaitingOrg) {
					t.Errorf("statistics %s: place %+v, %v", statistics, p, err)
				}
				if read > tc.orgs+2*most {
					t.Errorf("statistics %s: a place in line reads %d rows of %d waiting", statistics, read, tc.runs+1)
				}
			}
		})
	}
}
