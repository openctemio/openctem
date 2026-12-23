package postgres

import (
	"context"
	"database/sql"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// claimTenant claims every due scan and returns tenantID's claim (nil: none).
// The database is shared with other tests, whose claims are not looked at.
func claimTenant(ctx context.Context, t *testing.T, repo *ScanRepository, tenantID shared.ID, now time.Time) *scan.ScheduleClaim {
	t.Helper()
	claims, err := repo.ClaimDueScans(ctx, scan.ScheduleClaimRequest{Now: now, Limit: 100000, Lease: time.Minute})
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	i := slices.IndexFunc(claims, func(c scan.ScheduleClaim) bool { return c.TenantID == tenantID })
	if i < 0 {
		return nil
	}
	return &claims[i]
}

func expireScheduleClaim(t *testing.T, db *sql.DB, scanID shared.ID) {
	t.Helper()
	mustExec(t, db, `UPDATE scans SET schedule_claim_until = NOW() - interval '1 second' WHERE id = $1`, scanID.String())
}

func seedDueScan(t *testing.T, db *sql.DB, tenantID shared.ID, due time.Time) shared.ID {
	t.Helper()
	id := shared.NewID()
	mustExec(t, db,
		`INSERT INTO scans (id, tenant_id, name, scan_type, scanner_name, schedule_type, next_run_at, status)
		 VALUES ($1, $2, $3, 'single', 'nuclei', 'daily', $4, 'active')`,
		id.String(), tenantID.String(), "claim probe "+id.String(), due)
	return id
}

func nextRunOf(t *testing.T, db *sql.DB, scanID shared.ID) *time.Time {
	t.Helper()
	var next sql.NullTime
	if err := db.QueryRowContext(context.Background(), `SELECT next_run_at FROM scans WHERE id = $1`, scanID.String()).Scan(&next); err != nil {
		t.Fatal(err)
	}
	return nullTimeValue(next)
}

// One winner per due occurrence among replicas. The claim is a lease: the
// occurrence stays due, is not handed out again while the lease holds, and
// is when it ran out, with the attempt counted. A new occurrence starts
// again at attempt 1.
func TestClaimDueScans_OneWinnerPerOccurrence(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo := NewScanRepository(&DB{DB: db})
	tenantID := seedScanTriggerTenant(ctx, t, db)
	due := time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)
	scanID := seedDueScan(t, db, tenantID, due)

	var mu sync.Mutex
	var won []scan.ScheduleClaim
	var wg sync.WaitGroup
	for range 8 { // eight "replicas" racing for the same occurrence
		wg.Add(1)
		go func() {
			defer wg.Done()
			claims, err := repo.ClaimDueScans(ctx, scan.ScheduleClaimRequest{Now: time.Now(), Limit: 100000, Lease: time.Minute})
			if err != nil {
				t.Errorf("claim: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, c := range claims {
				if c.ScanID == scanID {
					won = append(won, c)
				}
			}
		}()
	}
	wg.Wait()
	if len(won) != 1 || !won[0].Occurrence.Equal(due) || won[0].Attempt != 1 || won[0].TenantID != tenantID || won[0].HasRun {
		t.Fatalf("claims = %+v, want exactly one of %s", won, due)
	}
	if next := nextRunOf(t, db, scanID); next == nil || !next.Equal(due) {
		t.Fatalf("next_run_at = %v: the claim must leave the occurrence due", next)
	}

	expireScheduleClaim(t, db, scanID)
	again := claimTenant(ctx, t, repo, tenantID, time.Now())
	if again == nil || again.Attempt != 2 {
		t.Fatalf("claim after the lease ran out = %+v, want attempt 2", again)
	}
	// The first holder lost it: it can settle nothing.
	next := due.Add(24 * time.Hour)
	if ok, err := repo.SkipOccurrence(ctx, won[0], &next); err != nil || ok {
		t.Fatalf("a lost claim settled the occurrence: %v %v", ok, err)
	}
	if ok, err := repo.SkipOccurrence(ctx, *again, &next); err != nil || !ok {
		t.Fatalf("skip: %v %v", ok, err)
	}
	if c := claimTenant(ctx, t, repo, tenantID, time.Now()); c != nil {
		t.Fatalf("claimed before it is due: %+v", c)
	}
	if c := claimTenant(ctx, t, repo, tenantID, next); c == nil || c.Attempt != 1 {
		t.Fatalf("next occurrence = %+v, want claimable at attempt 1", c)
	}

	// A paused scan is not claimed.
	expireScheduleClaim(t, db, scanID)
	mustExec(t, db, `UPDATE scans SET status = 'paused' WHERE id = $1`, scanID.String())
	if c := claimTenant(ctx, t, repo, tenantID, next); c != nil {
		t.Fatal("claimed a paused scan")
	}
}

// Every write on a claim is scoped to the claim's organization and to the
// occurrence it is about.
func TestScheduleClaim_SettleIsTenantScopedAndCompareAndSet(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo := NewScanRepository(&DB{DB: db})
	tenantID := seedScanTriggerTenant(ctx, t, db)
	other := seedScanTriggerTenant(ctx, t, db)
	due := time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)
	scanID := seedDueScan(t, db, tenantID, due)
	next := due.Add(24 * time.Hour)
	c := claimTenant(ctx, t, repo, tenantID, time.Now())
	if c == nil {
		t.Fatal("not claimed")
	}

	settle := map[string]func(scan.ScheduleClaim) (bool, error){
		"advance": func(c scan.ScheduleClaim) (bool, error) { return repo.AdvanceServed(ctx, c, &next) },
		"skip":    func(c scan.ScheduleClaim) (bool, error) { return repo.SkipOccurrence(ctx, c, &next) },
		"miss": func(c scan.ScheduleClaim) (bool, error) {
			return repo.MissOccurrence(ctx, c, &next, scan.MissReasonPlatformUnavailable)
		},
		"retry":   func(c scan.ScheduleClaim) (bool, error) { return repo.RetryOccurrence(ctx, c, time.Hour) },
		"release": func(c scan.ScheduleClaim) (bool, error) { return repo.ReleaseOccurrence(ctx, c) },
	}
	foreign := *c
	foreign.TenantID = other
	stale := *c
	stale.Occurrence = due.Add(-time.Hour)
	for name, f := range settle {
		for what, bad := range map[string]scan.ScheduleClaim{"another organization": foreign, "another occurrence": stale} {
			if ok, err := f(bad); err != nil || ok {
				t.Errorf("%s for %s: ok=%v err=%v", name, what, ok, err)
			}
		}
	}
	// No run exists, so the schedule does not advance even for the holder.
	if ok, err := repo.AdvanceServed(ctx, *c, &next); err != nil || ok {
		t.Fatalf("advanced an occurrence without a run: %v %v", ok, err)
	}
	if got := nextRunOf(t, db, scanID); got == nil || !got.Equal(due) {
		t.Fatalf("next_run_at = %v, want untouched", got)
	}
	if got, err := repo.GetByTenantAndID(ctx, tenantID, scanID); err != nil || got.LastMissedAt != nil {
		t.Fatalf("a refused write left a misfire note (err %v)", err)
	}

	// A released claim is free at once and does not count as an attempt.
	if ok, err := repo.ReleaseOccurrence(ctx, *c); err != nil || !ok {
		t.Fatalf("release: %v %v", ok, err)
	}
	if c = claimTenant(ctx, t, repo, tenantID, time.Now()); c == nil || c.Attempt != 1 {
		t.Fatalf("after a release: %+v, want claimable at attempt 1", c)
	}
	// A postponed one is not.
	if ok, err := repo.RetryOccurrence(ctx, *c, time.Hour); err != nil || !ok {
		t.Fatalf("retry: %v %v", ok, err)
	}
	if c = claimTenant(ctx, t, repo, tenantID, time.Now()); c != nil {
		t.Fatal("claimed before its retry delay passed")
	}
}

// The watch keeps its start while somebody reports in, and starts again
// after a silence longer than the gap.
func TestWatchSchedule_RestartsOnlyAfterASilence(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo := NewScanRepository(&DB{DB: db})
	first, err := repo.WatchSchedule(ctx, "a", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if since, err := repo.WatchSchedule(ctx, "b", time.Minute); err != nil || !since.Equal(first) {
		t.Fatalf("another replica restarted the watch: %v -> %v (%v)", first, since, err)
	}
	mustExec(t, db, `UPDATE controller_leases SET expires_at = NOW() - interval '1 second' WHERE name = $1`, scheduleWatchLease)
	if since, err := repo.WatchSchedule(ctx, "a", time.Minute); err != nil || !since.After(first) {
		t.Fatalf("watch after a silence = %v (%v), want a new start", since, err)
	}
}
