package main

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestUnfinishedReportsNotice(t *testing.T) {
	notice := func(db *sql.DB, limit time.Duration) string {
		var out strings.Builder
		unfinishedReportsNotice(t.Context(), db, limit, func(f string, a ...any) { fmt.Fprintf(&out, f+"\n", a...) })
		return out.String()
	}
	if got := notice(testdb.EmptyDatabase(t, "reports_notice_empty"), time.Minute); got != "" {
		t.Errorf("a new installation is told %q, want nothing", got)
	}

	db := testdb.PrivateDatabase(t, "reports_notice", "../../migrations")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO tenants (id, name, slug) VALUES (md5('t')::uuid, 'Secret name', 'reports-notice')`)
	exec(`INSERT INTO sensors (id, tenant_id, name, status, api_key_hash, api_key_prefix) VALUES (md5('s')::uuid, md5('t')::uuid, 'secret-sensor', 'active', 'h', 'p')`)
	// A report of one segment and its commit, with the state of their jobs.
	report := func(state, segment, commit string, days int) {
		t.Helper()
		var id string
		if err := db.QueryRowContext(t.Context(), `INSERT INTO ingest_reports (id, tenant_id, sensor_id, report_id, state, media_type, header_digest, expires_at, updated_at)
			VALUES (gen_random_uuid(), md5('t')::uuid, md5('s')::uuid, gen_random_uuid(), $1, 'application/json', 'd', now(), now() - make_interval(days => $2)) RETURNING id`,
			state, days).Scan(&id); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO ingest_jobs (id, tenant_id, sensor_id, report_id, payload, payload_sha, status, protocol, ingest_report_id, segment_seq, content_digest, media_type)
			SELECT gen_random_uuid(), md5('t')::uuid, md5('s')::uuid, $1::text || k, 'sealed', decode(md5($1::text || k), 'hex'), st, 2, $1::uuid, seq, 'd', 'application/json'
			FROM (VALUES ('s', $2::text, 0), ('c', $3::text, NULL::int)) v(k, st, seq)`, id, segment, commit)
	}
	// Left alone by the new version, or run again by it.
	report("queued", "dead", "completed", 29)
	report("queued", "dead", "pending", 31)
	report("queued", "processing", "dead", 31)
	report("queued", "completed", "completed", 31)
	report("completed", "dead", "completed", 31)
	report("expired", "dead", "completed", 31)
	report("failed", "dead", "dead", 31)
	if got := notice(db, time.Minute); got != "" {
		t.Errorf("nothing is given up on, told %q", got)
	}

	report("queued", "dead", "completed", 31)
	report("receiving", "completed", "dead", 31)
	report("processing", "completed", "completed", 31)
	got := notice(db, time.Minute)
	if !strings.Contains(got, "3 were left unfinished") || !strings.Contains(got, "30 more days") || strings.Contains(strings.ToLower(got), "secret") {
		t.Errorf("notice: %q", got)
	}
	if got := notice(db, time.Nanosecond); got != "" && !strings.Contains(got, "could not be counted") {
		t.Errorf("out of time: %q", got)
	}

	// The count that cannot read the table says so and quotes no database text.
	exec(`ALTER TABLE ingest_jobs RENAME COLUMN segment_seq TO gone`)
	if got := notice(db, time.Minute); !strings.Contains(got, "could not be counted") || strings.Contains(got, "segment_seq") {
		t.Errorf("unreadable table: %q", got)
	}
	// A database from before the table is asked nothing.
	exec(`ALTER TABLE ingest_jobs RENAME TO later`)
	if failed := failedStatements(t, db, func() {
		if got := notice(db, time.Minute); got != "" {
			t.Errorf("without the table: %q", got)
		}
	}); failed != 0 {
		t.Errorf("without the table: %d statements failed in the database, want none", failed)
	}
}
