package integration

// Run statistics stay within range: attack_simulations rates are fractions in
// 0..1 and an automation's successes + failures never exceed its total runs. The
// checks reject an out-of-range write, and the validate migration validates a
// clean table but leaves the check NOT VALID (no failed upgrade, no data
// change) when rows are out of range. Run in a transaction that is rolled
// back; the migrations are found by name.

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func readRunRateMigration(t *testing.T, name, suffix string) string {
	t.Helper()
	files, err := filepath.Glob("../../migrations/*_" + name + "." + suffix + ".sql")
	if err != nil || len(files) != 1 {
		t.Fatalf("migration file %s.%s: %v %v", name, suffix, files, err)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMigrationRunRateChecks(t *testing.T) {
	if testdb.URL() == "" {
		testdb.Skipf(t, "DATABASE_URL not set")
	}
	addUp := readRunRateMigration(t, "run_rate_checks_not_valid", "up")
	addDown := readRunRateMigration(t, "run_rate_checks_not_valid", "down")
	validate := readRunRateMigration(t, "run_rate_checks_validate", "up")

	db, err := sql.Open("postgres", testdb.MigratorURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	// rejects runs q in a savepoint and wants a check violation.
	rejects := func(what, q string, args ...any) {
		t.Helper()
		exec(`SAVEPOINT sp`)
		_, err := tx.ExecContext(ctx, q, args...)
		var pqErr *pq.Error
		if !errors.As(err, &pqErr) || pqErr.Code != "23514" {
			t.Errorf("%s: want a check violation (23514), got %v", what, err)
		}
		exec(`ROLLBACK TO SAVEPOINT sp`)
	}
	validated := func(table, name string) bool {
		t.Helper()
		var ok bool
		if err := tx.QueryRowContext(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid = $1::regclass AND conname = $2`, table, name).Scan(&ok); err != nil {
			t.Fatalf("constraint %s: %v", name, err)
		}
		return ok
	}

	tenantID := shared.NewID().String()
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tenantID, "runrate-"+tenantID[:8])
	simSQL := `INSERT INTO attack_simulations (id, tenant_id, name, detection_rate, prevention_rate) VALUES ($1, $2, 'sim', $3, $4)`
	wfSQL := `INSERT INTO automations (tenant_id, name, total_runs, successful_runs, failed_runs) VALUES ($1, 'wf-' || md5(random()::text), $2, $3, $4)`

	// Fresh schema (all migrations applied): in-range rows pass, others fail.
	exec(simSQL, shared.NewID().String(), tenantID, 0.5, 1)
	exec(wfSQL, tenantID, 4, 3, 1)
	rejects("detection rate as a percentage", simSQL, shared.NewID().String(), tenantID, 1.7, 0)
	rejects("negative prevention rate", simSQL, shared.NewID().String(), tenantID, 0, -0.1)
	rejects("more successes than runs", wfSQL, tenantID, 100, 171, 0)
	rejects("successes + failures above total", wfSQL, tenantID, 4, 3, 2)
	rejects("negative counter", wfSQL, tenantID, 1, -1, 0)
	// Counters near the int4 limit: the sum must not overflow (it did while the
	// columns were integer: "integer out of range" instead of a check violation).
	rejects("successes + failures above total near 2147483647", wfSQL, tenantID, 2147483647, 2147483647, 2147483647)
	exec(wfSQL, tenantID, 2147483647, 2147483647, 0)

	// Back before the migration, with an out-of-range row of each table.
	exec(addDown)
	badSim := shared.NewID().String()
	exec(simSQL, badSim, tenantID, 1.7, 0)
	exec(wfSQL, tenantID, 100, 171, 0)
	exec(wfSQL, tenantID, 2147483647, 2147483647, 2147483647)

	// Adding NOT VALID succeeds on such a table; validating leaves it NOT VALID.
	exec(addUp)
	exec(validate)
	if validated("attack_simulations", "chk_attack_simulations_rates") {
		t.Error("chk_attack_simulations_rates validated over an out-of-range row")
	}
	if validated("automations", "chk_automations_run_counters") {
		t.Error("chk_automations_run_counters validated over inconsistent counters")
	}
	// Still enforced for new writes while NOT VALID.
	rejects("new out-of-range rate while NOT VALID", simSQL, shared.NewID().String(), tenantID, 2, 0)

	// Once the rows are in range, the validate migration validates.
	exec(`DELETE FROM attack_simulations WHERE id = $1`, badSim)
	exec(`DELETE FROM automations WHERE tenant_id = $1 AND successful_runs + failed_runs > total_runs`, tenantID)
	exec(validate)
	if !validated("attack_simulations", "chk_attack_simulations_rates") || !validated("automations", "chk_automations_run_counters") {
		t.Error("checks not validated over in-range rows")
	}
}
