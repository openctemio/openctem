package postgres

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/controllerlease"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A server clock that ran ahead and was set back leaves leases whose times lie
// in the future. The tests store such times; none of them waits.

func clockLease(t *testing.T, db *sql.DB) (*ControllerLeaseRepository, string) {
	t.Helper()
	name := "test-clock:" + shared.NewID().String()
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM controller_leases WHERE name = $1`, name)
	})
	return NewControllerLeaseRepository(&DB{DB: db}), name
}

// storeLease stores a lease of epoch 7 taken by "old", with its times relative
// to the clock of the database.
func storeLease(t *testing.T, db *sql.DB, name string, acquired, expires time.Duration) controllerlease.Lease {
	t.Helper()
	mustExec(t, db, `INSERT INTO controller_leases (name, holder, epoch, acquired_at, expires_at)
		VALUES ($1, 'old', 7, NOW() + make_interval(secs => $2), NOW() + make_interval(secs => $3))
		ON CONFLICT (name) DO UPDATE SET holder = 'old', epoch = 7,
			acquired_at = EXCLUDED.acquired_at, expires_at = EXCLUDED.expires_at`,
		name, acquired.Seconds(), expires.Seconds())
	return controllerlease.Lease{Name: name, Holder: "old", Epoch: 7}
}

func TestControllerLease_TakenOverOnlyWhenItsTimesAreImpossible(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo, name := clockLease(t, db)

	const longest = controllerlease.MaxTTL + shared.ClockTolerance
	cases := []struct {
		name              string
		acquired, expires time.Duration
		want              bool
	}{
		{"taken now", 0, time.Minute, false},
		{"held and renewed for days", -72 * time.Hour, time.Minute, false},
		{"longest lease", 0, controllerlease.MaxTTL, false},
		{"end just inside the limit", 0, longest - 30*time.Second, false},
		{"end just past the limit", 0, longest + 30*time.Second, true},
		{"start just inside the tolerance", shared.ClockTolerance - 30*time.Second, time.Hour, false},
		{"start just past the tolerance", shared.ClockTolerance + 30*time.Second, time.Hour, true},
		{"clock ran seven hours ahead", 7 * time.Hour, 7*time.Hour + time.Minute, true},
		{"clock ran a year ahead", 365 * 24 * time.Hour, 365*24*time.Hour + time.Minute, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			old := storeLease(t, db, name, c.acquired, c.expires)
			l, ok, err := repo.TryAcquire(ctx, name, "new", time.Minute)
			if err != nil || ok != c.want {
				t.Fatalf("take = %v, %v; want %v", ok, err, c.want)
			}
			if !c.want {
				if held, err := repo.Renew(ctx, old, time.Minute); err != nil || !held {
					t.Fatalf("the holder of a valid lease cannot renew it: %v %v", held, err)
				}
				return
			}
			if l.Epoch != old.Epoch+1 {
				t.Fatalf("epoch = %d, want %d", l.Epoch, old.Epoch+1)
			}
			// The old holder is fenced off by the epoch.
			if held, _ := repo.Renew(ctx, old, time.Minute); held {
				t.Fatal("the old holder renewed the lease after the takeover")
			}
			if err := repo.Release(ctx, old); err != nil {
				t.Fatal(err)
			}
			if _, ok, _ := repo.TryAcquire(ctx, name, "third", time.Minute); ok {
				t.Fatal("the old holder's release freed the new lease")
			}
		})
	}
}

func TestControllerLease_ImpossibleLeaseHasOneWinner(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo, name := clockLease(t, db)
	storeLease(t, db, name, 7*time.Hour, 7*time.Hour+time.Minute)

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		wins int
	)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := repo.TryAcquire(ctx, name, "replica-"+string(rune('a'+i)), time.Minute)
			if err != nil {
				t.Errorf("acquire: %v", err)
			}
			if ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d replicas took the lease, want exactly 1", wins)
	}
}

// A job that started while the clock was ahead and still runs keeps its lease
// once it renewed it with the right time.
func TestControllerLease_RenewingHolderKeepsItAfterTheClockWasSetBack(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo, name := clockLease(t, db)
	old := storeLease(t, db, name, 7*time.Hour, 7*time.Hour+time.Minute)

	if held, err := repo.Renew(ctx, old, time.Minute); err != nil || !held {
		t.Fatalf("renew = %v, %v", held, err)
	}
	if _, ok, err := repo.TryAcquire(ctx, name, "new", time.Minute); err != nil || ok {
		t.Fatalf("a renewed lease was taken: %v %v", ok, err)
	}
}

// A job that started before the clock ran ahead and ended while it was ahead
// must not leave a lease that ends in the future: a released lease stores no
// time of the clock at all.
func TestControllerLease_ReleaseDoesNotStoreTheClock(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo, name := clockLease(t, db)
	old := storeLease(t, db, name, -time.Minute, time.Minute)
	if err := repo.Release(ctx, old); err != nil {
		t.Fatal(err)
	}
	var past bool
	if err := db.QueryRowContext(ctx, `SELECT expires_at < NOW() - interval '1 year' FROM controller_leases WHERE name = $1`,
		name).Scan(&past); err != nil {
		t.Fatal(err)
	}
	if !past {
		t.Fatal("a released lease ends at the time of the clock, which may be ahead")
	}
}

func TestControllerLease_TakeoverIsLoggedOnce(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo, name := clockLease(t, db)
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	lines := func() (n int, last string) {
		for l := range strings.Lines(buf.String()) {
			if strings.Contains(l, name) {
				n, last = n+1, l
			}
		}
		return n, last
	}

	storeLease(t, db, name, -time.Hour, -time.Minute)
	if _, ok, err := repo.TryAcquire(ctx, name, "a", time.Minute); err != nil || !ok {
		t.Fatalf("take of an expired lease: %v %v", ok, err)
	}
	if n, l := lines(); n != 0 {
		t.Fatalf("an ordinary take was logged: %s", l)
	}
	storeLease(t, db, name, 7*time.Hour, 7*time.Hour+time.Minute)
	for range 3 {
		_, _, _ = repo.TryAcquire(ctx, name, "b", time.Minute)
	}
	n, l := lines()
	if n != 1 || !strings.Contains(l, "level=WARN") || !strings.Contains(l, "ahead=7h") {
		t.Fatalf("%d lines, last %q; want one warning that says 7h", n, l)
	}
}

// What people read as "you can ask again at" ignores an impossible lease too.
func TestRunNowLeases_IgnoreImpossibleTimes(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	tenant := seedScanTriggerTenant(ctx, t, db)
	sweep, limiter := NewEASMSweepRepository(&DB{DB: db}), NewDiscoveryRunLimiter(&DB{DB: db})
	key := "test-clock-run:" + tenant.String()
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM controller_leases WHERE name IN ($1, $2)`, key, runNowLease(tenant))
	})
	for _, name := range []string{key, runNowLease(tenant)} {
		storeLease(t, db, name, 7*time.Hour, 7*time.Hour+15*time.Minute)
	}
	if at, err := limiter.AvailableAt(ctx, []string{key}); err != nil || len(at) != 0 {
		t.Errorf("discovery: available at %v, %v; want now", at, err)
	}
	if at, err := sweep.RunNowAvailableAt(ctx, tenant); err != nil || !at.IsZero() {
		t.Errorf("sweep: available at %v, %v; want now", at, err)
	}
	if ok, _, err := limiter.Acquire(ctx, key, 15*time.Minute); err != nil || !ok {
		t.Errorf("discovery run refused: %v %v", ok, err)
	}
	if ok, _, err := sweep.Acquire(ctx, tenant, 15*time.Minute); err != nil || !ok {
		t.Errorf("sweep refused: %v %v", ok, err)
	}
	// The window itself still holds.
	if ok, at, err := sweep.Acquire(ctx, tenant, 15*time.Minute); err != nil || ok || at.IsZero() {
		t.Errorf("second sweep inside the window: %v %v %v", ok, at, err)
	}
}

func TestWatchSchedule_StartInTheFutureBeginsAgain(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo := NewScanRepository(&DB{DB: db})
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM controller_leases WHERE name = $1`, scheduleWatchLease)
	})
	storeLease(t, db, scheduleWatchLease, 7*time.Hour, 7*time.Hour+time.Minute)
	since, err := repo.WatchSchedule(ctx, "a", time.Minute)
	if err != nil || since.After(time.Now().Add(time.Minute)) {
		t.Fatalf("the watch starts at %v, %v; want now", since, err)
	}
	if again, err := repo.WatchSchedule(ctx, "b", time.Minute); err != nil || !again.Equal(since) {
		t.Fatalf("the watch moved to %v, %v; want %v", again, err, since)
	}
}
