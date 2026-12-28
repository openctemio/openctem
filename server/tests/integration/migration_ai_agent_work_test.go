package integration

// The migrations of docs/specs/agent-work.md, agent_work and those after it:
// going back is refused before anything is lost while work is open, and an index
// that a failed build left behind never takes the place of the one before it.

import (
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/testdb"
)

const aiAgentWorkMigrations = "../../migrations"

// migrateUntilError runs the files from version on, as the migration command
// does, and returns the first error.
func migrateUntilError(t *testing.T, db *sql.DB, from int, down bool) error {
	t.Helper()
	suffix := ".up.sql"
	if down {
		suffix = ".down.sql"
	}
	files, err := filepath.Glob(filepath.Join(aiAgentWorkMigrations, "2026122[7-9]*"+suffix))
	if err != nil || len(files) == 0 {
		t.Fatalf("no migrations: %v", err)
	}
	slices.Sort(files)
	if down {
		slices.Reverse(files)
	}
	for _, f := range files {
		version, err := strconv.Atoi(strings.SplitN(filepath.Base(f), "_", 2)[0])
		if err != nil {
			t.Fatal(err)
		}
		if version < from {
			continue
		}
		body, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(t.Context(), string(body)); err != nil {
			t.Logf("%s: %v", filepath.Base(f), err)
			return err
		}
	}
	return nil
}

// newestAIAgentWorkMigration is where going back meets the work of agents first:
// that migration has to refuse.
func newestAIAgentWorkMigration(t *testing.T) int {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(aiAgentWorkMigrations, "*_agent_work*.down.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no migrations: %v", err)
	}
	version, err := strconv.Atoi(strings.SplitN(filepath.Base(slices.Max(files)), "_", 2)[0])
	if err != nil {
		t.Fatal(err)
	}
	return version
}

func TestMigrationAIAgentWork_DownWithWorkOpen(t *testing.T) {
	db := testdb.PrivateDatabase(t, "migagentwork", aiAgentWorkMigrations)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	count := func(q string) (n int) {
		t.Helper()
		if err := db.QueryRowContext(t.Context(), q).Scan(&n); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
		return n
	}
	tenant, finding := uuid.NewString(), uuid.NewString()
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'a', $1::text)`, tenant)
	// Two agents on one finding: the first, and the independent look beside it.
	exec(`WITH runs AS (
			INSERT INTO ai_runs (tenant_id, use_case, kind, subject_type, subject_id, executor, status, independent)
			SELECT $1::uuid, 'triage', 'handoff_check.v1', 'finding', $2::uuid, 'external', 'queued', second FROM unnest(ARRAY[false, true]) second RETURNING id)
		INSERT INTO ai_run_handoffs (run_id, tenant_id, ai_agent_name, finding_id, kind, batch_id)
		SELECT id, $1::uuid, 'x', $2::uuid, 'check', gen_random_uuid() FROM runs`, tenant, finding)
	from := testdb.MigrationVersion(t, aiAgentWorkMigrations, "agent_work")
	// Newer migrations of other features go back first; what they take away is
	// their own.
	if err := migrateUntilError(t, db, newestAIAgentWorkMigration(t)+1, true); err != nil {
		t.Fatal(err)
	}
	tables := count(`SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public'`)

	if err := migrateUntilError(t, db, from, true); err == nil || !strings.Contains(err.Error(), "still open") {
		t.Fatalf("down with work open: %v", err)
	}
	if n := count(`SELECT count(*) FROM pg_index WHERE NOT indisvalid`); n != 0 {
		t.Errorf("%d invalid indexes left behind", n)
	}
	if n := count(`SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public'`); n != tables {
		t.Errorf("%d columns, %d before: something was taken away", n, tables)
	}
	if n := count(`SELECT count(*) FROM ai_run_handoffs WHERE open`); n != 2 {
		t.Errorf("%d open pieces of work, want 2", n)
	}
	if n := count(`SELECT count(*) FROM permissions WHERE id = 'ai_work:take'`); n != 1 {
		t.Error("the permission is gone")
	}

	exec(`UPDATE ai_run_handoffs SET open = false, stop_reason = 'by_person'`)
	exec(`UPDATE ai_runs SET status = 'canceled' WHERE executor = 'external'`)
	if err := migrateUntilError(t, db, from, true); err != nil {
		t.Fatalf("down with nothing open: %v", err)
	}
	if err := migrateUntilError(t, db, from, false); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if n := count(`SELECT count(*) FROM pg_index WHERE NOT indisvalid`); n != 0 {
		t.Errorf("%d invalid indexes after up again", n)
	}
}

func TestMigrationAIAgentWork_AnIndexThatFailedToBuild(t *testing.T) {
	db := testdb.PrivateDatabase(t, "migagentindex", aiAgentWorkMigrations)
	old := testdb.MigrationVersion(t, aiAgentWorkMigrations, "ai_runs_in_flight_old_index")
	if err := migrateUntilError(t, db, old, true); err != nil {
		t.Fatal(err)
	}
	// What a build that was cut off leaves behind.
	if _, err := db.ExecContext(t.Context(), `UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'uq_ai_runs_one_in_flight'::regclass`); err != nil {
		t.Fatal(err)
	}
	if err := migrateUntilError(t, db, testdb.MigrationVersion(t, aiAgentWorkMigrations, "ai_runs_in_flight_without_independent"), false); err == nil {
		t.Error("the unfinished index passed for a finished one")
	}
	var valid bool
	if err := db.QueryRowContext(t.Context(), `SELECT COALESCE(bool_and(indisvalid), false) FROM pg_index WHERE indexrelid = to_regclass('uq_ai_runs_in_flight')`).Scan(&valid); err != nil || !valid {
		t.Errorf("the index before it is gone (%v): two agents could take one finding", err)
	}
}
