package postgres

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// One record per cause, the count of its period, and the migration both ways
// (docs/specs/ci-wrong-audience.md R1, R2).
func TestUnverifiedRefusals_PerCauseAndPeriod_DB(t *testing.T) {
	dir := "../../../migrations"
	db := testdb.PrivateDatabase(t, "ci_refusals", dir)
	ctx := context.Background()
	repo := NewCIRunRepository(&DB{DB: db})
	tenant := newIngestJobTestTenant(t, db)
	const issuer = "https://gitlab.example.com"
	if _, err := db.ExecContext(ctx, `INSERT INTO ci_trust_configs (id, tenant_id, name, provider, issuer, audience)
		VALUES ($1, $2, 'gitlab', 'gitlab', $3, 'aud')`, shared.NewID().String(), tenant.String(), issuer); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	add := func(cause string, at time.Time, n int) {
		t.Helper()
		if err := repo.RecordUnverifiedRefusal(ctx, cirun.UnverifiedRefusal{TenantID: tenant, Issuer: issuer, Reason: "not_verified",
			Cause: cause, LastSeen: at, Count: n}); err != nil {
			t.Fatal(err)
		}
	}
	get := func() map[string]cirun.UnverifiedRefusal {
		t.Helper()
		list, err := repo.ListUnverifiedRefusals(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]cirun.UnverifiedRefusal{}
		for _, u := range list {
			out[u.Cause] = u
		}
		return out
	}
	add("audience", t0, 3)
	add("signature", t0.Add(time.Minute), 100)
	add("audience", t0.Add(6*24*time.Hour), 2)
	got := get()
	if a := got["audience"]; a.Count != 5 || !a.FirstSeen.Equal(t0) || got["signature"].Count != 100 {
		t.Fatalf("records %+v, want 5 since the first day beside 100 of the signature", got)
	}

	// The previous version still writes during an upgrade: its statements
	// fail and change nothing (it logs that and answers the job as always).
	if _, err := db.ExecContext(ctx, `UPDATE ci_unverified_refusals SET count = count + 1, last_seen = $4, cause = 'expired'
		WHERE tenant_id = $1 AND issuer = $2 AND reason = $3`, tenant.String(), issuer, "not_verified", t0); err == nil {
		t.Fatal("the update of the previous version merged two causes")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO ci_unverified_refusals (tenant_id, issuer, reason, cause, first_seen, last_seen, count)
		VALUES ($1, $2, 'keys_unavailable', 'dns', $3, $3, 1) ON CONFLICT (tenant_id, issuer, reason) DO NOTHING`,
		tenant.String(), issuer, t0); err == nil {
		t.Fatal("the insert of the previous version was expected to fail")
	}
	if after := get(); len(after) != 2 || after["audience"].Count != 5 {
		t.Fatalf("records after the writes of the previous version: %+v", after)
	}

	// Down: one row, the counts added, the cause seen last. Up again.
	v := testdb.MigrationVersion(t, dir, "ci_unverified_refusals_per_cause")
	testdb.Migrate(t, db, dir, v, math.MaxInt, true)
	// Plain SQL: the repository reads columns that later migrations add.
	var rows, count int
	var cause string
	var first time.Time
	if err := db.QueryRowContext(ctx, `SELECT count(*), max(cause), max(count), min(first_seen) FROM ci_unverified_refusals
		WHERE tenant_id = $1`, tenant.String()).Scan(&rows, &cause, &count, &first); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || cause != "audience" || count != 105 || !first.Equal(t0) {
		t.Fatalf("after down: %d rows, %s %d since %s", rows, cause, count, first)
	}
	testdb.Migrate(t, db, dir, v, math.MaxInt, false)
	if g := get(); len(g) != 1 || g["audience"].Count != 105 {
		t.Fatalf("after up again: %+v", g)
	}

	// 7 quiet days: a new period.
	late := t0.Add(6*24*time.Hour + cirun.UnverifiedRefusalRetention + time.Second)
	add("audience", late, 1)
	if a := get()["audience"]; a.Count != 1 || !a.FirstSeen.Equal(late) {
		t.Fatalf("after 7 quiet days: %+v, want a new period", a)
	}
}
