package postgres

import (
	"context"
	"math"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// The per-asset recompute functions run their one statement with the generic
// plan (migration dash_recompute_generic_plan): with custom plans every call
// planned the statement again, which was most of the cost of a dirty-queue
// claim at volume. A CREATE OR REPLACE that forgets to repeat the setting
// drops it silently; this test catches that.
func TestDashboardRecomputeGenericPlan_DB(t *testing.T) {
	dir := "../../../migrations"
	db := testdb.PrivateDatabase(t, "dash_generic_plan", dir)
	v := testdb.MigrationVersion(t, dir, "dash_recompute_generic_plan")

	config := func(fn string) string {
		t.Helper()
		var cfg string
		if err := db.QueryRowContext(context.Background(), `SELECT COALESCE(array_to_string(proconfig, ';'), '') FROM pg_proc WHERE oid = $1::regprocedure`,
			fn).Scan(&cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	fns := []string{"public.dash_recompute_asset(uuid, uuid)", "public.compliance_posture_recompute(uuid, uuid)"}
	check := func(stage string, want bool) {
		t.Helper()
		for _, fn := range fns {
			if got := strings.Contains(config(fn), "plan_cache_mode=force_generic_plan"); got != want {
				t.Fatalf("%s: %s generic plan pinned = %v, want %v (config %q)", stage, fn, got, want, config(fn))
			}
		}
	}
	check("after up", true)
	testdb.Migrate(t, db, dir, v, math.MaxInt, true)
	check("after down", false)
	testdb.Migrate(t, db, dir, v, math.MaxInt, false)
	check("after up again", true)
}
