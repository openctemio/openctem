package main

import (
	"database/sql"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
)

// The list the check asks about is what the count reads.
func TestPriorityModelTables(t *testing.T) {
	ctes, read := map[string]bool{}, map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^(?:WITH RECURSIVE\s+)?([a-z]+) AS (?:MATERIALIZED )?\(`).FindAllStringSubmatch(priorityModelSQL, -1) {
		ctes[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`(?:FROM|JOIN) ([a-z_]+)`).FindAllStringSubmatch(priorityModelSQL, -1) {
		if !ctes[m[1]] {
			read[m[1]] = true
		}
	}
	got := slices.Sorted(maps.Keys(read))
	if !slices.Equal(got, priorityModelTables) {
		t.Errorf("the count reads %v,\nthe check asks about %v", got, priorityModelTables)
	}
}

// failedStatements is how many transactions f left rolled back in the
// database: every failed statement, and the count's own transaction, which
// is only opened when there is something to count.
func failedStatements(t *testing.T, db *sql.DB, f func()) int64 {
	t.Helper()
	read := func() (n int64) {
		t.Helper()
		// Each connection reports its counters when it is idle; this asks
		// them to now, on a connection of its own.
		if _, err := db.ExecContext(t.Context(), `SELECT pg_stat_force_next_flush()`); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(t.Context(), `SELECT xact_rollback FROM pg_stat_database WHERE datname = current_database()`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	db.SetMaxOpenConns(1)
	before := read()
	f()
	return read() - before
}

func TestUpgradeNotice(t *testing.T) {
	if scoring.PriorityModelVersion != 3 {
		t.Fatal("the count is about model 3: replace priority_model_3.sql or remove it with the next model")
	}
	notice := func(db *sql.DB, limit time.Duration) string {
		var out strings.Builder
		priorityModelNotice(t.Context(), db, limit, func(f string, a ...any) { fmt.Fprintf(&out, f+"\n", a...) })
		return out.String()
	}
	if got := notice(testdb.EmptyDatabase(t, "model_notice_empty"), time.Minute); got != "" {
		t.Errorf("a new installation is told %q, want nothing", got)
	}

	db := testdb.PrivateDatabase(t, "model_notice", "../../migrations")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`DELETE FROM scoring_changes WHERE model_version = 3 AND source = 'platform_model'`)
	exec(`INSERT INTO tenants (id, name, slug) SELECT md5('t' || i)::uuid, 'Secret name ' || i, 'notice-' || i FROM generate_series(1, 3) i`)
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status, exposure, is_internet_accessible, criticality)
		SELECT md5('a' || i)::uuid, md5('t' || i)::uuid, 'secret-host-' || i, 'domain', 'active', 'private', i < 3, 'medium' FROM generate_series(1, 3) i`)
	// Organization 1: one high finding due in 100 days, one without a due date, one closed, one set by hand.
	// Organization 2: one known exploited. Organization 3: its asset was not reached.
	exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, title, message, severity, status, fingerprint, is_in_kev,
			priority_class, priority_class_override, sla_deadline, first_detected_at)
		SELECT gen_random_uuid(), md5('t' || o)::uuid, md5('a' || o)::uuid, 'sca', 'x', 'secret title', 'm', 'high', st, 'f' || row_number() OVER (), kev,
			'P2', hand, now() + make_interval(days => due), now() - interval '90 days'
		FROM (VALUES (1, 'new', false, false, 100), (1, 'new', false, false, NULL), (1, 'resolved', false, false, NULL), (1, 'new', false, true, NULL),
			(2, 'confirmed', true, false, 100), (3, 'new', false, false, 100)) v(o, st, kev, hand, due)`)

	got := notice(db, time.Minute)
	for _, want := range []string{"P2 to P1: 2", "P1 to P0: 1", "2 organizations", "2 due dates", "1 finding"} {
		if !strings.Contains(got, want) {
			t.Errorf("notice lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(strings.ToLower(got), "secret") {
		t.Errorf("the notice names somebody:\n%s", got)
	}
	if got := notice(db, time.Nanosecond); !strings.Contains(got, "could not be counted") {
		t.Errorf("out of time: %q", got)
	}
	// The tables exist and cannot be read: never told as nothing to change.
	exec(`ALTER TABLE threat_model_threats RENAME COLUMN score TO gone`)
	if got := notice(db, time.Minute); !strings.Contains(got, "could not be counted") || strings.Contains(got, "threat_model") {
		t.Errorf("unreadable table: %q", got)
	}
	exec(`ALTER TABLE threat_model_threats RENAME COLUMN gone TO score`)

	// A database from before a table: nothing is asked of it, and nothing is
	// said about findings that were not counted. The statements that failed
	// are the ones the database would have logged.
	exec(`ALTER TABLE scoring_changes RENAME TO scoring_changes_later`)
	for _, table := range priorityModelTables {
		if table == "findings" {
			continue // no findings: no installation, above
		}
		exec(`ALTER TABLE ` + table + ` RENAME TO later`)
		failed := failedStatements(t, db, func() {
			got := notice(db, time.Minute)
			if !strings.Contains(got, "nothing to check beforehand") || strings.Contains(got, "no open finding") || strings.Contains(got, table) {
				t.Errorf("without %s: %q", table, got)
			}
		})
		if failed != 0 {
			t.Errorf("without %s: %d statements failed in the database, want none", table, failed)
		}
		exec(`ALTER TABLE later RENAME TO ` + table)
	}
	exec(`ALTER TABLE scoring_changes_later RENAME TO scoring_changes`)
	exec(`INSERT INTO scoring_changes (kind, source, model_version, summary) VALUES ('finding_priority', 'platform_model', 3, 'x')`)
	if got := notice(db, time.Minute); got != "" {
		t.Errorf("the model already runs, told %q", got)
	}
}
