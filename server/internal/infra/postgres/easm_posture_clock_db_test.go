package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A posture stamped while the host clock ran hours ahead (computed_at and
// next_refresh_at in the future) is due at once, so the score does not read
// "computed in 3h" until real time passes the stamp. A stamp within the clock
// tolerance, and one whose healing refresh already failed (it waits for the
// retry its failure scheduled), are not due.
func TestEASMPostureClaim_FutureStamp_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "posture_clock", "../../../migrations")
	repo := NewEASMPostureRepository(&DB{DB: db})
	ctx := context.Background()
	ahead, near, failed, due := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	for _, tid := range []shared.ID{ahead, near, failed, due} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tid.String(), "t-"+tid.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.EnsureState(ctx, tid); err != nil {
			t.Fatal(err)
		}
	}
	set := func(tid shared.ID, computed, next string, failedAt bool) {
		t.Helper()
		q := `UPDATE easm_posture_state SET computed_at = now() + $2::interval, next_refresh_at = now() + $3::interval,
			failed_at = CASE WHEN $4 THEN now() END WHERE tenant_id = $1`
		if _, err := db.ExecContext(ctx, q, tid.String(), computed, next, failedAt); err != nil {
			t.Fatal(err)
		}
	}
	set(ahead, "2 hours 17 minutes", "3 hours 17 minutes", false)
	set(near, "30 seconds", "1 hour", false)
	set(failed, "2 hours 17 minutes", "15 minutes", true)
	set(due, "-1 hour", "-1 minute", false)

	got, err := repo.ClaimDueForPlatform(ctx, time.Now(), 10, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	claimed := map[shared.ID]bool{}
	for _, id := range got {
		claimed[id] = true
	}
	want := map[shared.ID]bool{ahead: true, due: true}
	for _, tid := range []shared.ID{ahead, near, failed, due} {
		if claimed[tid] != want[tid] {
			t.Errorf("tenant claimed = %v, want %v (ahead %v, near %v, failed %v, due %v)", claimed[tid], want[tid], tid == ahead, tid == near, tid == failed, tid == due)
		}
	}
	// Claimed once: the lease keeps it from the next pass.
	again, err := repo.ClaimDueForPlatform(ctx, time.Now(), 10, 5*time.Minute)
	if err != nil || len(again) != 0 {
		t.Errorf("second claim = %d, %v (want 0)", len(again), err)
	}
}
