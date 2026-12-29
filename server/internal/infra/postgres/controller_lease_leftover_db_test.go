package postgres

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/controllerlease"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Versions up to v0.37.0 took the lease of a background controller for up to
// 24 hours, and a killed server left it behind. This version takes such a
// lease over, and only such a lease.
func TestControllerLease_LeftByAnEarlierVersion(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo := NewControllerLeaseRepository(&DB{DB: db})
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	const limit = 5*time.Minute + shared.ClockTolerance
	cases := []struct {
		name, prefix string
		expires      time.Duration
		want         bool
	}{
		{"controller, a day", "controller:", controllerlease.MaxTTL, true},
		{"controller, an hour", "controller:", time.Hour, true},
		{"controller, just past the limit", "controller:", limit + 30*time.Second, true},
		{"controller, just inside the limit", "controller:", limit - 30*time.Second, false},
		{"controller, taken by this version", "controller:", 5 * time.Minute, false},
		{"another lease, a day", "easm_run_now:", controllerlease.MaxTTL, false},
		{"the prefix inside a name", "x-controller:", controllerlease.MaxTTL, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			name := c.prefix + "test-" + shared.NewID().String()
			t.Cleanup(func() {
				_, _ = db.ExecContext(context.Background(), `DELETE FROM controller_leases WHERE name = $1`, name)
			})
			buf.Reset()
			old := storeLease(t, db, name, -time.Minute, c.expires)
			l, ok, err := repo.TryAcquire(ctx, name, "new", 5*time.Minute)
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
			// A server of the earlier version that still runs is fenced off.
			if held, _ := repo.Renew(ctx, old, controllerlease.MaxTTL); held {
				t.Fatal("the old holder renewed the lease after the takeover")
			}
			if err := repo.Release(ctx, old); err != nil {
				t.Fatal(err)
			}
			if _, ok, _ := repo.TryAcquire(ctx, name, "third", time.Minute); ok {
				t.Fatal("the new lease was free after the old holder's release")
			}
			// The clock was right, so the log does not say it was wrong.
			if out := buf.String(); strings.Contains(out, "clock") || !strings.Contains(out, "left by an earlier version") {
				t.Fatalf("log: %s", out)
			}
		})
	}
}

// The limits on "run now" and on discovery take a lease for a whole window on
// purpose; the short lease of the controllers does not touch them.
func TestRunNowLeases_LongWindowStillHolds(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	tenant := seedScanTriggerTenant(ctx, t, db)
	sweep, limiter := NewEASMSweepRepository(&DB{DB: db}), NewDiscoveryRunLimiter(&DB{DB: db})
	key := "test-window:" + tenant.String()
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM controller_leases WHERE name IN ($1, $2)`, key, runNowLease(tenant))
	})
	const window = 20 * time.Hour
	for i, want := range []bool{true, false} {
		if ok, _, err := sweep.Acquire(ctx, tenant, window); err != nil || ok != want {
			t.Errorf("sweep %d: %v %v, want %v", i, ok, err, want)
		}
		if ok, _, err := limiter.Acquire(ctx, key, window); err != nil || ok != want {
			t.Errorf("discovery %d: %v %v, want %v", i, ok, err, want)
		}
	}
	at, err := sweep.RunNowAvailableAt(ctx, tenant)
	if left := time.Until(at); err != nil || left < window-time.Minute {
		t.Errorf("sweep available in %v, %v; want %v", left, err, window)
	}
	free, err := limiter.AvailableAt(ctx, []string{key})
	if left := time.Until(free[key]); err != nil || left < window-time.Minute {
		t.Errorf("discovery available in %v, %v; want %v", left, err, window)
	}
}

func TestControllerLease_Holder(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	repo, name := clockLease(t, db)
	if h, err := repo.Holder(ctx, name); err != nil || h != "" {
		t.Fatalf("holder of a lease nobody took = %q, %v", h, err)
	}
	storeLease(t, db, name, 0, time.Minute)
	if h, err := repo.Holder(ctx, name); err != nil || h != "old" {
		t.Fatalf("holder = %q, %v; want old", h, err)
	}
}
