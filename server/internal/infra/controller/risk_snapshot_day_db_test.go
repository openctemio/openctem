package controller

import (
	"context"
	"database/sql"
	"net/url"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The day of a risk snapshot, and the days it counts, are UTC days whatever
// the time zones of the process and of the database session are. Each case
// runs just after midnight of one of them, where a local day is another day.
func TestRiskSnapshot_DayIsUTC_DB(t *testing.T) {
	base := testdb.URL()
	if base == "" {
		t.Skip("DATABASE_URL not set; skipping risk snapshot DB test")
	}
	zone := func(name string) *time.Location {
		loc, err := time.LoadLocation(name)
		if err != nil {
			t.Fatal(err)
		}
		return loc
	}
	// Long ago, so no other test's snapshot has this day.
	for _, tc := range []struct {
		name    string
		now     time.Time
		session string
		day     string
	}{
		{"process east of UTC, its midnight", time.Date(2001, 3, 3, 0, 30, 0, 0, zone("Asia/Ho_Chi_Minh")), "UTC", "2001-03-02"},
		{"process west of UTC, UTC midnight", time.Date(2001, 3, 2, 19, 30, 0, 0, zone("America/New_York")), "UTC", "2001-03-03"},
		{"session east of UTC, its midnight", time.Date(2001, 3, 2, 10, 30, 0, 0, time.UTC), "Pacific/Kiritimati", "2001-03-02"},
		{"session west of UTC, UTC midnight", time.Date(2001, 3, 3, 0, 30, 0, 0, time.UTC), "America/Los_Angeles", "2001-03-03"},
		{"both away from UTC, on opposite sides", time.Date(2001, 3, 3, 0, 30, 0, 0, zone("Asia/Ho_Chi_Minh")), "America/Los_Angeles", "2001-03-02"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openInZone(t, base, tc.session)
			ctx := context.Background()
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := db.ExecContext(ctx, q, args...); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			tenant, asset := shared.NewID(), shared.NewID()
			t.Cleanup(func() {
				_, _ = db.ExecContext(context.Background(), `DELETE FROM risk_snapshots WHERE snapshot_date = $1::date`, tc.day)
				_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant.String())
			})
			exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'snapshot day', $2)`, tenant.String(), "rsd-"+tenant.String())
			exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`,
				asset.String(), tenant.String(), "rsd-"+asset.String())

			start, err := time.Parse(time.DateOnly, tc.day) // the UTC midnight that starts the day
			if err != nil {
				t.Fatal(err)
			}
			fixed := func(at time.Time, severity string, took time.Duration) {
				t.Helper()
				id := shared.NewID()
				exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, first_detected_at, resolved_at)
					VALUES ($1, $2, $3, 'sast', 'rsd-tool', 'm', $4, $5, 'resolved', $6, $7)`,
					id.String(), tenant.String(), asset.String(), severity, "rsd-"+id.String(), at.Add(-took), at)
			}
			// Closed today: 1 at the start and 2 at the end of the UTC day.
			// Around it 1 before and 2 after, so a day that is shifted either
			// way counts another number.
			fixed(start.Add(-time.Minute), "low", time.Hour)
			fixed(start.Add(time.Minute), "low", time.Hour)
			end := start.AddDate(0, 0, 1)
			for _, m := range []time.Duration{-2, -1, 1, 2} {
				fixed(end.Add(m*time.Minute), "low", time.Hour)
			}
			// Time to fix: from the start of the UTC day 30 days ago.
			window := start.AddDate(0, 0, -30)
			fixed(window.Add(-time.Minute), "high", 90*time.Hour)
			fixed(window.Add(time.Minute), "high", 10*time.Hour)

			c := NewRiskSnapshotController(db, logger.NewNop())
			c.now = func() time.Time { return tc.now }
			for range 2 { // a second run of the day updates the same row
				if _, err := c.Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
			}

			var rows, closed int
			var day string
			var mttr sql.NullFloat64
			if err := db.QueryRowContext(ctx, `SELECT count(*), min(snapshot_date)::text, min(findings_closed_today), min(mttr_high_hours)
				FROM risk_snapshots WHERE tenant_id = $1`, tenant.String()).Scan(&rows, &day, &closed, &mttr); err != nil {
				t.Fatal(err)
			}
			if rows != 1 || day != tc.day {
				t.Errorf("%d rows, day %s, want one row of %s", rows, day, tc.day)
			}
			if closed != 3 {
				t.Errorf("closed today = %d, want the 3 of the UTC day", closed)
			}
			if !mttr.Valid || mttr.Float64 < 9.9 || mttr.Float64 > 10.1 {
				t.Errorf("hours to fix (high) = %v, want 10: only the fix inside 30 UTC days", mttr)
			}
		})
	}
}

// openInZone connects with the session time zone set to zone.
func openInZone(t *testing.T, base, zone string) *sql.DB {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("TimeZone", zone)
	u.RawQuery = q.Encode()
	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var got string
	if err := db.QueryRowContext(context.Background(), `SHOW TimeZone`).Scan(&got); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	if got != zone {
		t.Fatalf("session time zone = %s, want %s", got, zone)
	}
	return db
}
