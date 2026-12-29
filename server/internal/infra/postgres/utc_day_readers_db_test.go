package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/module"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/sqlday"
)

// The trends count in UTC days, weeks and months whatever the time zone of
// the database session is. Every row sits a minute from the edge of a UTC
// period, so a session's own midnight puts it in the wrong one.
func TestTrendsUseUTCDays_DB(t *testing.T) {
	for _, zone := range []string{"UTC", "Pacific/Kiritimati", "Etc/GMT+12"} {
		t.Run(zone, func(t *testing.T) {
			ctx := context.Background()
			db := testdb.InZone(t, zone)
			tenant := seedTestTenant(ctx, t, db)
			assetID := seedOwnedAsset(ctx, t, db, tenant, nil)
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := db.ExecContext(ctx, q, args...); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			now := time.Now().UTC()
			today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
			month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
			monday := today.AddDate(0, 0, -(int(today.Weekday())+6)%7)
			repo := NewDashboardRepository(db)
			const days = 7
			first := today.AddDate(0, 0, -days) // the first day of the window

			created := func(at time.Time, severity string) {
				t.Helper()
				id := shared.NewID()
				exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, first_detected_at, created_at)
					VALUES ($1, $2, $3, 'sast', 'ud-tool', 'm', $4, $5, 'new', $6, $6)`,
					id.String(), tenant.String(), assetID.String(), severity, "ud-"+id.String(), at)
			}

			t.Run("findings per month", func(t *testing.T) {
				created(month.Add(time.Minute), "critical")
				created(month.Add(-time.Minute), "low")
				got, err := repo.GetFindingTrend(ctx, tenant, nil, 2)
				if err != nil {
					t.Fatal(err)
				}
				want := []module.FindingTrendPoint{
					{Date: month.AddDate(0, -1, 0).Format("Jan"), Low: 1},
					{Date: month.Format("Jan"), Critical: 1},
				}
				if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
					t.Errorf("months = %+v, want %+v", got, want)
				}
				exec(`DELETE FROM findings WHERE tenant_id = $1`, tenant.String())
			})

			t.Run("findings per week", func(t *testing.T) {
				created(monday.Add(time.Minute), "high")
				created(monday.Add(-time.Minute), "high")
				created(monday.Add(-2*time.Minute), "high")
				got, err := repo.GetRiskVelocity(ctx, tenant, nil, 1)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != 2 || !got[0].Week.Equal(monday.AddDate(0, 0, -7)) || !got[1].Week.Equal(monday) ||
					got[0].NewCount != 2 || got[1].NewCount != 1 {
					t.Errorf("weeks = %+v, want 2 in the week of %s and 1 in the week of %s", got, monday.AddDate(0, 0, -7), monday)
				}
			})

			t.Run("risk trend, scoring changes and score change", func(t *testing.T) {
				for i, risk := range map[int]float64{-1: 99, 0: 10, days: 20} {
					exec(`INSERT INTO risk_snapshots (tenant_id, snapshot_date, risk_score_avg, findings_open) VALUES ($1, $2::date, $3, 0)`,
						tenant.String(), first.AddDate(0, 0, i).Format(time.DateOnly), risk)
				}
				for at, summary := range map[time.Time]string{first.Add(-time.Minute): "before", first.Add(time.Minute): "inside"} {
					exec(`INSERT INTO scoring_changes (tenant_id, kind, source, summary, created_at) VALUES ($1, 'asset_risk', 'risk_settings', $2, $3)`,
						tenant.String(), summary, at)
				}
				points, err := repo.GetRiskTrend(ctx, tenant, days)
				if err != nil {
					t.Fatal(err)
				}
				if len(points) != 2 || points[0].Date != first.Format(time.DateOnly) || points[1].Date != today.Format(time.DateOnly) {
					t.Fatalf("trend = %+v, want %s and %s", points, first.Format(time.DateOnly), today.Format(time.DateOnly))
				}
				var own []string
				for _, p := range points {
					for _, c := range p.ScoringChanges {
						if c.Source == "risk_settings" { // the organization's own, not the platform's
							own = append(own, c.Summary)
						}
					}
				}
				if len(own) != 1 || own[0] != "inside" {
					t.Errorf("scoring changes = %v, want the one inside the window", own)
				}
				exec(`UPDATE assets SET risk_score = 40 WHERE id = $1`, assetID.String())
				sum, err := repo.GetExecutiveSummary(ctx, tenant, nil, nil, days)
				if err != nil {
					t.Fatal(err)
				}
				if sum.RiskScoreCurrent == nil || *sum.RiskScoreCurrent != 40 || sum.RiskScoreChange == nil || *sum.RiskScoreChange != 30 {
					t.Errorf("score %v, change %v, want 40 and 30 (from the first day of the window)", sum.RiskScoreCurrent, sum.RiskScoreChange)
				}
			})

			t.Run("asset activity per day", func(t *testing.T) {
				for _, at := range []time.Time{today.Add(-2 * time.Minute), today.Add(-time.Minute), today.Add(time.Second)} {
					exec(`INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source, changed_at)
						VALUES ($1, $2, 'internet_exposure_changed', 'is_internet_accessible', 'false', 'true', 'system', $3)`,
						tenant.String(), assetID.String(), at)
				}
				got, err := NewAssetStateHistoryRepository(&DB{DB: db}).GetActivityTimeline(ctx, tenant, today.Add(-time.Hour), today.Add(time.Hour), nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != 2 || !got[0].Date.Equal(today.AddDate(0, 0, -1)) || got[0].ExposureChange != 2 ||
					!got[1].Date.Equal(today) || got[1].ExposureChange != 1 {
					t.Errorf("activity = %+v, want 2 on the day before %s and 1 on it", got, today.Format(time.DateOnly))
				}
			})

			t.Run("helpers", func(t *testing.T) {
				var day, of string
				var start time.Time
				if err := db.QueryRowContext(ctx, `SELECT (`+sqlday.Today+`)::text, (`+sqlday.Of("$1::timestamptz")+`)::text, `+sqlday.Start("$2::date"),
					first.Add(-time.Minute), first.Format(time.DateOnly)).Scan(&day, &of, &start); err != nil {
					t.Fatal(err)
				}
				if day != time.Now().UTC().Format(time.DateOnly) && day != today.Format(time.DateOnly) {
					t.Errorf("Today = %s, want %s", day, today.Format(time.DateOnly))
				}
				if of != first.AddDate(0, 0, -1).Format(time.DateOnly) || !start.Equal(first) {
					t.Errorf("Of = %s, Start = %s, want the day before %s and %s", of, start, first.Format(time.DateOnly), first)
				}
			})
		})
	}
}
