package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The budget of docs/specs/prepared-cve-figures.md, R11: what the marks of the
// CVE figures add to a write of findings. "Without" is the marking function
// from before them with their other triggers off; a second "without" run in
// every round is the control, which shows the noise of the machine.
//
// A measurement, not part of the normal run: it changes a function of the
// database it is pointed at (and puts it back), so give it its own.
//
//	OPENCTEM_MEASURE=1 go test -run CVEFigureMarks_WriteCost ./internal/infra/postgres/
func TestCVEFigureMarks_WriteCost_DB(t *testing.T) {
	if os.Getenv("OPENCTEM_MEASURE") != "1" {
		t.Skip("set OPENCTEM_MEASURE=1 to measure")
	}
	ctx := context.Background()
	db := openGroupsDB(t)
	owner, err := sql.Open("postgres", os.Getenv("DATABASE_MIGRATE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })

	rounds := 24
	if n, err := strconv.Atoi(os.Getenv("OPENCTEM_MEASURE_ROUNDS")); err == nil && n > 0 {
		rounds = n
	}
	exec := func(q interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	}, query string, args ...any) {
		t.Helper()
		if _, err := q.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%.120s: %v", query, err)
		}
	}

	// The two sides. The function bodies are read from the migration, so the
	// test measures what ships.
	function := func(file string) string {
		t.Helper()
		b, err := os.ReadFile("../../../migrations/" + file)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		start := strings.Index(s, "CREATE OR REPLACE FUNCTION public.dash_mark_from_finding_update()")
		if start < 0 {
			t.Fatalf("%s: no marking function", file)
		}
		end := strings.Index(s[start:], "\n$$;")
		return s[start : start+end+4]
	}
	before := function("20261230152529_cve_figure_marks.down.sql")
	after := function("20261230152529_cve_figure_marks.up.sql")
	side := func(with bool) {
		t.Helper()
		body, state := before, "DISABLE"
		if with {
			body, state = after, "ENABLE"
		}
		exec(owner, body)
		exec(owner, `ALTER TABLE findings `+state+` TRIGGER trg_findings_zz_fix_known`)
		for _, op := range []string{"insert", "delete", "update"} {
			exec(owner, `ALTER TABLE finding_remediation_keys `+state+` TRIGGER trg_finding_remediation_keys_cve_`+op)
		}
	}
	exec(owner, `ALTER TABLE findings SET (autovacuum_enabled = false)`)
	t.Cleanup(func() {
		side(true)
		exec(owner, `ALTER TABLE findings RESET (autovacuum_enabled)`)
	})

	// One connection for every write, without the role's statement timeout.
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	exec(conn, `SET statement_timeout = 0`)

	// 100,000 findings with a 2 KB document: 1,000 on the first asset, 10,000
	// on the second, the rest spread over 100 more.
	tenant := seedTestTenant(ctx, t, db)
	assets := make([]shared.ID, 102)
	ids := make([]string, len(assets))
	for i := range assets {
		assets[i] = seedTestAsset(ctx, t, db, tenant)
		ids[i] = assets[i].String()
	}
	const metadata = `jsonb_build_object('fixed_versions', jsonb_build_array('1.2.' || g %%%% 9), 'evidence',
		(SELECT string_agg(md5(g::text || i::text), '') FROM generate_series(1, 60) i))`
	insert := fmt.Sprintf(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint,
			status, cve_id, cvss_score, first_detected_at, last_seen_at, remediation, metadata)
		SELECT md5($1::text || $2::text || g)::uuid, $1::uuid, %s, 'sca', 'measure', repeat('message ', 20), 'high',
			md5($2::text || g), 'new', 'CVE-2026-' || lpad((g %%%% 5000)::text, 5, '0'), 7.5, now() - interval '30 days',
			now() - interval '1 day', jsonb_build_object('fix_available', g %%%% 2 = 0, 'text', repeat(md5(g::text), 16)),
			`+metadata+`
		FROM generate_series($3::int, $4::int) g`, "%s")
	seed := fmt.Sprintf(insert, `CASE WHEN g <= 1000 THEN ($5::uuid[])[1] WHEN g <= 11000 THEN ($5::uuid[])[2]
		ELSE ($5::uuid[])[3 + g % 100] END`)
	for from := 1; from <= 100000; from += 5000 {
		exec(conn, seed, tenant.String(), "seed", from, from+4999, pq.Array(ids))
	}
	insertNew := fmt.Sprintf(insert, `$5::uuid`)
	exec(owner, `VACUUM ANALYZE findings`)

	findingsOf := func(asset shared.ID) []string {
		t.Helper()
		var out []string
		if err := conn.QueryRowContext(ctx, `SELECT array_agg(id::text) FROM findings WHERE tenant_id = $1 AND asset_id = $2`,
			tenant.String(), asset.String()).Scan(pq.Array(&out)); err != nil {
			t.Fatal(err)
		}
		return out
	}
	exec(conn, `CREATE TEMP TABLE measure_docs (id uuid PRIMARY KEY, remediation jsonb, metadata jsonb)`)

	type stmt struct {
		query string
		args  []any
	}
	type write struct {
		name  string
		limit float64 // percent; 0 reports without failing
		stmts func(size int, asset shared.ID, found []string) []stmt
	}
	// The documents of the findings of the current size, as the application
	// would send them.
	var docIDs, docRemediation, docMetadata []string
	writes := []write{
		{"last seen only", 3, func(_ int, _ shared.ID, found []string) []stmt {
			return []stmt{{`UPDATE findings SET last_seen_at = clock_timestamp(), occurrence_count = occurrence_count + 1
				WHERE tenant_id = $1 AND id = ANY($2::uuid[])`, []any{tenant.String(), pq.Array(found)}}}
		}},
		// The application's write: new values sent as parameters.
		{"documents sent back", 5, func(_ int, _ shared.ID, _ []string) []stmt {
			return []stmt{{`UPDATE findings f SET last_seen_at = clock_timestamp(), remediation = v.remediation::jsonb,
					metadata = v.metadata::jsonb
				FROM unnest($2::uuid[], $3::text[], $4::text[]) AS v(id, remediation, metadata)
				WHERE f.tenant_id = $1 AND f.id = v.id`,
				[]any{tenant.String(), pq.Array(docIDs), pq.Array(docRemediation), pq.Array(docMetadata)}}}
		}},
		// Values that arrive compressed, from another table: the trigger has to
		// unpack them. Nothing in the application writes this way.
		{"documents copied", 0, func(_ int, _ shared.ID, found []string) []stmt {
			return []stmt{{`UPDATE findings f SET last_seen_at = clock_timestamp(), remediation = d.remediation, metadata = d.metadata
				FROM measure_docs d WHERE f.tenant_id = $1 AND f.id = d.id AND f.id = ANY($2::uuid[])`,
				[]any{tenant.String(), pq.Array(found)}}}
		}},
		{"new findings", 5, func(size int, asset shared.ID, _ []string) []stmt {
			return []stmt{
				{insertNew, []any{tenant.String(), "new", 1, size, asset.String()}},
				{`INSERT INTO finding_remediation_keys (finding_id, tenant_id, remediation_key, title)
					SELECT md5($1::text || 'new' || g)::uuid, $1::uuid, 'measure:' || g % 50, 'measure'
					FROM generate_series(1, $2::int) g`, []any{tenant.String(), size}},
			}
		}},
		{"status change", 3, func(_ int, _ shared.ID, found []string) []stmt {
			return []stmt{{`UPDATE findings SET status = 'confirmed' WHERE tenant_id = $1 AND id = ANY($2::uuid[])`,
				[]any{tenant.String(), pq.Array(found)}}}
		}},
		{"scope edit", 3, func(_ int, asset shared.ID, _ []string) []stmt {
			return []stmt{{`UPDATE assets SET out_of_scope_kind = 'retired', out_of_scope_since = now()
				WHERE tenant_id = $1 AND id = $2`, []any{tenant.String(), asset.String()}}}
		}},
	}

	// Every write is rolled back, so each run meets the same table. The first
	// execution after a change of sides only warms the plans.
	timed := func(with bool, stmts []stmt) float64 {
		t.Helper()
		side(with)
		var took time.Duration
		for range 2 {
			tx, err := conn.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			for _, q := range stmts {
				exec(tx, q.query, q.args...)
			}
			took = time.Since(start)
			if err := tx.Rollback(); err != nil {
				t.Fatal(err)
			}
		}
		return float64(took.Microseconds()) / 1000
	}
	explained := func(with bool, stmts []stmt) (float64, map[string]float64) {
		t.Helper()
		side(with)
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		total, triggers := 0.0, map[string]float64{}
		for _, q := range stmts {
			var raw []byte
			if err := tx.QueryRowContext(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) `+q.query, q.args...).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plans []struct {
				Execution float64 `json:"Execution Time"`
				Triggers  []struct {
					Name       string  `json:"Trigger Name"`
					Constraint string  `json:"Constraint Name"`
					Time       float64 `json:"Time"`
				} `json:"Triggers"`
			}
			if err := json.Unmarshal(raw, &plans); err != nil {
				t.Fatal(err)
			}
			total += plans[0].Execution
			for _, tr := range plans[0].Triggers {
				if tr.Constraint == "" {
					triggers[tr.Name] += tr.Time
				}
			}
		}
		return total, triggers
	}
	// The triggers the marks added or changed.
	ours := func(name string) bool {
		return name == "trg_findings_zz_fix_known" || strings.Contains(name, "_cve_") ||
			strings.HasPrefix(name, "trg_findings_dash_dirty_update") || name == "trg_findings_dash_update"
	}
	median := func(v []float64) float64 {
		s := slices.Clone(v)
		slices.Sort(s)
		return (s[(len(s)-1)/2] + s[len(s)/2]) / 2
	}
	load := func() string {
		b, _ := os.ReadFile("/proc/loadavg")
		return strings.TrimSpace(string(b))
	}

	t.Logf("%d rounds, %d CPUs, load at start %s", rounds, runtime.NumCPU(), load())
	for i, size := range []int{1000, 10000} {
		asset := assets[i]
		found := findingsOf(asset)
		if len(found) != size {
			t.Fatalf("asset %d holds %d findings, want %d", i, len(found), size)
		}
		exec(conn, `TRUNCATE measure_docs`)
		exec(conn, `INSERT INTO measure_docs SELECT id, remediation || '{}'::jsonb, metadata || '{}'::jsonb
			FROM findings WHERE tenant_id = $1 AND asset_id = $2`, tenant.String(), asset.String())
		exec(conn, `ANALYZE measure_docs`)
		if err := conn.QueryRowContext(ctx, `SELECT array_agg(id::text), array_agg(remediation::text), array_agg(metadata::text)
			FROM measure_docs`).Scan(pq.Array(&docIDs), pq.Array(&docRemediation), pq.Array(&docMetadata)); err != nil {
			t.Fatal(err)
		}
		n := rounds
		if size > 1000 {
			n = max(8, rounds/3)
		}
		// OPENCTEM_MEASURE_WRITES narrows the run to the writes it matches.
		only := regexp.MustCompile(os.Getenv("OPENCTEM_MEASURE_WRITES"))
		for _, w := range writes {
			if !only.MatchString(w.name) {
				continue
			}
			stmts := w.stmts(size, asset, found)
			var plain, marked, ratio, control, again []float64
			for round := range n {
				var a, b, c float64
				if round%2 == 0 {
					a = timed(false, stmts)
					c = timed(false, stmts)
					b = timed(true, stmts)
				} else {
					b = timed(true, stmts)
					c = timed(false, stmts)
					a = timed(false, stmts)
				}
				plain, marked, again = append(plain, a), append(marked, b), append(again, c)
				ratio, control = append(ratio, 100*(b/a-1)), append(control, 100*(c/a-1))
				exec(owner, `VACUUM findings`)
				exec(owner, `VACUUM finding_remediation_keys`)
			}
			var share []float64
			names := map[string][]float64{}
			for range 7 {
				base, was := explained(false, stmts)
				_, now := explained(true, stmts)
				added := 0.0
				for name, ms := range now {
					if ours(name) {
						added += ms - was[name]
						names[name] = append(names[name], ms-was[name])
					}
				}
				share = append(share, 100*added/base)
			}
			parts := make([]string, 0, len(names))
			for name, ms := range names {
				parts = append(parts, fmt.Sprintf("%s %+.1f ms", name, median(ms)))
			}
			slices.Sort(parts)
			t.Logf("%-24s %6d rows: %d rounds; best run added %+6.1f%% (control %+5.1f%%); triggers added %+6.1f%% of the write: %s",
				w.name, size, n, 100*(slices.Min(marked)/slices.Min(plain)-1), 100*(slices.Min(again)/slices.Min(plain)-1),
				median(share), strings.Join(parts, ", "))
			got := median(ratio)
			t.Logf("%-24s %6d rows: without %8.1f ms, with %8.1f ms, added %+6.1f%% (limit %.0f%%), control %+5.1f%%, load %s",
				w.name, size, median(plain), median(marked), got, w.limit, median(control), load())
			if w.limit > 0 && got > w.limit {
				t.Errorf("%s, %d rows: the marks add %.1f%%, limit %.0f%%", w.name, size, got, w.limit)
			}
		}
	}
}
