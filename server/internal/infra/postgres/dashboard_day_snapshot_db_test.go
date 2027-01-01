package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The daily snapshot of the open findings (docs/specs/dashboard-daily-snapshot.md).

type dayRow struct {
	open, overdue, noDeadline, reachable, kev, assets, owned int
	oldest                                                   sql.NullInt64
	takenAt                                                  time.Time
}

// dayRows reads one stored day: "kind subject class" to its figures.
func dayRows(ctx context.Context, t *testing.T, db *sql.DB, tenant shared.ID, day time.Time) map[string]dayRow {
	t.Helper()
	rows, err := db.QueryContext(ctx, `SELECT subject_kind, subject_id, priority_class, open_count, overdue, no_deadline,
			reachable, kev, assets, assets_with_owner, oldest_open_days, taken_at
		FROM dash_open_day WHERE tenant_id = $1 AND day = $2::date`, tenant.String(), day.UTC().Format(time.DateOnly))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]dayRow{}
	for rows.Next() {
		var kind, id, class string
		var r dayRow
		if err := rows.Scan(&kind, &id, &class, &r.open, &r.overdue, &r.noDeadline, &r.reachable, &r.kev,
			&r.assets, &r.owned, &r.oldest, &r.takenAt); err != nil {
			t.Fatal(err)
		}
		out[kind+" "+id+" "+class] = r
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func dayKeyOf(kind string, id shared.ID, class string) string {
	if id.IsZero() {
		id = DashboardNoAssetID
	}
	return kind + " " + id.String() + " " + class
}

func seedDaySubject(ctx context.Context, t *testing.T, db *sql.DB, table string, tenant shared.ID) shared.ID {
	t.Helper()
	id := shared.NewID()
	mustExec(t, db, `INSERT INTO `+table+` (id, tenant_id, name) VALUES ($1, $2, $3)`, id.String(), tenant.String(), "day "+id.String())
	return id
}

func factsBuilt(ctx context.Context, t *testing.T, repo *DashboardFactsRepository, tenant shared.ID) {
	t.Helper()
	if _, err := repo.RebuildTenant(ctx, tenant, 100); err != nil {
		t.Fatalf("rebuild: %v", err)
	}
}

func writeDay(ctx context.Context, t *testing.T, repo *DashboardFactsRepository, tenant shared.ID, at time.Time) int {
	t.Helper()
	n, err := repo.WriteDaySnapshot(ctx, tenant, at)
	if err != nil {
		t.Fatalf("write day: %v", err)
	}
	return n
}

// Every figure of the organization's row is the live metric's, on data with
// every dimension the facts store and everything they leave out.
func TestDaySnapshot_EqualsLiveMetrics_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo, live := NewDashboardFactsRepository(&DB{DB: db}), NewDashboardWidgetRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	owner := seedGroupsUser(ctx, t, db, "day.example.com")
	assets := []shared.ID{seedOwnedAsset(ctx, t, db, tenant, &owner), seedOwnedAsset(ctx, t, db, tenant, &owner),
		seedOwnedAsset(ctx, t, db, tenant, nil)}
	// Contacts who do not answer for the asset: not an owner here.
	for _, role := range []string{"informed", "stakeholder"} {
		contact := seedGroupsUser(ctx, t, db, role+".example.com")
		mustExec(t, db, `INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, $3)`, assets[2].String(), contact.String(), role)
	}
	mustExec(t, db, `UPDATE asset_owners SET ownership_type = 'secondary' WHERE asset_id = $1`, assets[1].String())
	campaign := seedFactCampaign(ctx, t, db, tenant)
	seedFactMatrix(ctx, t, db, tenant, assets, campaign)
	// The matrix has few open findings per class: give each class every figure,
	// in different numbers, and an oldest finding of its own age.
	oldestOf := map[string]int{}
	for i, class := range dashboard.PriorityValues {
		oldestOf[class] = 201 + i
		for n := range 6 + i {
			asset, priority := &assets[n%len(assets)], class
			if n == 5 {
				asset = nil
			}
			if class == "none" {
				priority = ""
			}
			seedFactFinding(ctx, t, db, tenant, factFinding{asset: asset, severity: "medium", priority: priority, status: "confirmed",
				slaStatus: []string{"overdue", "exceeded", "not_applicable", "on_track", "warning"}[n%5], source: "sca",
				kev: n%2 == 0, reachable: n%3 == 0, detectedAgo: fmt.Sprintf("%d days", oldestOf[class]-n)})
		}
	}
	seedFactMatrix(ctx, t, db, other, []shared.ID{seedOwnedAsset(ctx, t, db, other, &owner)}, seedFactCampaign(ctx, t, db, other))

	// What no figure counts: a deleted asset, a private program's asset, one out
	// of scope, a held finding and a benchmark check, all older than the rest.
	deleted, program, hidden := seedOwnedAsset(ctx, t, db, tenant, &owner), seedOwnedAsset(ctx, t, db, tenant, &owner), seedOwnedAsset(ctx, t, db, tenant, &owner)
	old := func(asset shared.ID) shared.ID {
		return seedFactFinding(ctx, t, db, tenant, factFinding{asset: &asset, severity: "critical", priority: "P0", status: "new",
			slaStatus: "overdue", source: "sca", detectedAgo: "900 days"})
	}
	for _, a := range []shared.ID{deleted, program, hidden} {
		old(a)
	}
	mustExec(t, db, `UPDATE findings SET verification_state = 'held' WHERE id = $1`, old(assets[0]).String())
	mustExec(t, db, `UPDATE findings SET practice = 'compliance' WHERE id = $1`, old(assets[0]).String())
	mustExec(t, db, `UPDATE assets SET deleted_at = now() WHERE id = $1`, deleted.String())
	mustExec(t, db, `UPDATE assets SET program_only = true WHERE id = $1`, program.String())
	mustExec(t, db, `UPDATE assets SET out_of_scope_kind = 'retired', out_of_scope_since = now() WHERE id = $1`, hidden.String())
	mustExec(t, db, `UPDATE findings SET asset_out_of_scope = true WHERE asset_id = $1`, hidden.String())
	factsBuilt(ctx, t, repo, tenant)
	factsBuilt(ctx, t, repo, other)

	at := time.Now().UTC()
	writeDay(ctx, t, repo, tenant, at)
	got := dayRows(ctx, t, db, tenant, at)
	if len(got) != 15 {
		t.Fatalf("%d rows, want 3 subjects x 5 classes", len(got))
	}

	scope := dashboard.ReadScope{TenantID: tenant}
	count := func(f dashboard.WidgetFilter) map[string]int {
		t.Helper()
		rows, err := live.CountOpen(ctx, scope, f, []dashboard.Dimension{dashboard.DimPriorityClass})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, r := range rows {
			out[r.Keys[0]] = int(r.Count)
		}
		return out
	}
	yes := true
	open, overdue := count(dashboard.WidgetFilter{}), count(dashboard.WidgetFilter{SLAState: []string{"breached"}})
	noDeadline, reachable := count(dashboard.WidgetFilter{SLAState: []string{"none"}}), count(dashboard.WidgetFilter{Reachable: &yes})
	kev := count(dashboard.WidgetFilter{KEV: &yes})
	score, err := NewDashboardRepository(db).GetDataQualityScorecard(ctx, tenant, nil)
	if err != nil {
		t.Fatal(err)
	}
	if score.TotalAssets != 3 {
		t.Fatalf("live asset count %d, want 3", score.TotalAssets)
	}
	total := 0
	for _, class := range dashboard.PriorityValues {
		r := got[dayKeyOf("organization", shared.ID{}, class)]
		if r.open != open[class] || r.overdue != overdue[class] || r.noDeadline != noDeadline[class] ||
			r.reachable != reachable[class] || r.kev != kev[class] {
			t.Errorf("%s: stored %+v; live open %d, overdue %d, no deadline %d, reachable %d, kev %d", class, r,
				open[class], overdue[class], noDeadline[class], reachable[class], kev[class])
		}
		if r.open == 0 || r.overdue == 0 || r.noDeadline == 0 || r.reachable == 0 || r.kev == 0 {
			t.Errorf("%s: the data does not exercise every figure: %+v", class, r)
		}
		// The scorecard counts an owner in any role, the snapshot only primary
		// and secondary ones.
		if r.assets != score.TotalAssets || r.owned != 2 {
			t.Errorf("%s: %d assets, %d with an owner; want %d and 2", class, r.assets, r.owned, score.TotalAssets)
		}
		if !r.oldest.Valid || int(r.oldest.Int64) != oldestOf[class] {
			t.Errorf("%s: oldest %v days, want %d", class, r.oldest, oldestOf[class])
		}
		total += r.open
	}
	all, err := live.CountOpen(ctx, scope, dashboard.WidgetFilter{}, nil)
	if err != nil || int(all[0].Count) != total {
		t.Errorf("classes add up to %d, live total %v, %v", total, all, err)
	}
	if n := factCount(ctx, t, db, `SELECT count(*) FROM dash_open_day WHERE tenant_id = $1`, other.String()); n != 0 {
		t.Errorf("writing one organization stored %d rows of another", n)
	}
}

func TestDaySnapshot_Subjects_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewDashboardFactsRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	owner := seedGroupsUser(ctx, t, db, "day.example.com")
	both, one, none := seedOwnedAsset(ctx, t, db, tenant, &owner), seedOwnedAsset(ctx, t, db, tenant, nil), seedOwnedAsset(ctx, t, db, tenant, nil)
	foreign := seedOwnedAsset(ctx, t, db, other, nil)
	find := func(of shared.ID, asset *shared.ID, class, ago string) {
		seedFactFinding(ctx, t, db, of, factFinding{asset: asset, severity: "high", priority: class, status: "new",
			slaStatus: "on_track", source: "sca", detectedAgo: ago})
	}
	find(tenant, &both, "P0", "12 days")
	find(tenant, &both, "P1", "3 days")
	find(tenant, &one, "P0", "40 days")
	find(tenant, &none, "P0", "5 days")
	find(tenant, nil, "P0", "70 days")
	find(other, &foreign, "P0", "300 days")

	shop, pay, idle := seedDaySubject(ctx, t, db, "business_services", tenant), seedDaySubject(ctx, t, db, "business_services", tenant), seedDaySubject(ctx, t, db, "business_services", tenant)
	theirs := seedDaySubject(ctx, t, db, "business_services", other)
	link := func(of, service, asset shared.ID, kind string) {
		mustExec(t, db, `INSERT INTO business_service_assets (tenant_id, service_id, asset_id, dependency_type) VALUES ($1, $2, $3, $4)`,
			of.String(), service.String(), asset.String(), kind)
	}
	link(tenant, shop, both, "runs_on")
	link(tenant, shop, both, "depends_on") // the same asset twice in one service
	link(tenant, shop, one, "runs_on")
	link(tenant, pay, both, "runs_on") // and in a second service
	link(other, theirs, foreign, "runs_on")
	// A row of this organization that names a service of another one.
	link(tenant, theirs, none, "runs_on")

	unit, theirUnit := seedDaySubject(ctx, t, db, "business_units", tenant), seedDaySubject(ctx, t, db, "business_units", other)
	mustExec(t, db, `INSERT INTO business_unit_assets (id, tenant_id, business_unit_id, asset_id) VALUES ($1, $2, $3, $4)`,
		shared.NewID().String(), tenant.String(), unit.String(), both.String())
	// The same asset again and another one through a group of the unit.
	group := shared.NewID()
	mustExec(t, db, `INSERT INTO asset_groups (id, tenant_id, name, business_unit_id) VALUES ($1, $2, 'day group', $3)`, group.String(), tenant.String(), unit.String())
	for _, a := range []shared.ID{both, one} {
		mustExec(t, db, `INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, group.String(), a.String())
	}
	factsBuilt(ctx, t, repo, tenant)
	factsBuilt(ctx, t, repo, other)

	at := time.Now().UTC()
	writeDay(ctx, t, repo, tenant, at)
	writeDay(ctx, t, repo, other, at)
	got := dayRows(ctx, t, db, tenant, at)
	check := func(rows map[string]dayRow, kind string, id shared.ID, class string, open, oldest, assets, owned int) {
		t.Helper()
		r, ok := rows[dayKeyOf(kind, id, class)]
		age := -1
		if r.oldest.Valid {
			age = int(r.oldest.Int64)
		}
		if !ok || r.open != open || age != oldest || r.assets != assets || r.owned != owned {
			t.Errorf("%s %s: stored %v %+v; want open %d, oldest %d, assets %d, with owner %d", kind, class, ok, r, open, oldest, assets, owned)
		}
	}
	zero := shared.ID{}
	check(got, "organization", zero, "P0", 4, 70, 3, 1)
	check(got, "organization", zero, "P1", 1, 3, 3, 1)
	check(got, "organization", zero, "P2", 0, -1, 3, 1)
	check(got, "business_service", shop, "P0", 2, 40, 2, 1)
	check(got, "business_service", shop, "P1", 1, 3, 2, 1)
	check(got, "business_service", pay, "P0", 1, 12, 1, 1)
	check(got, "business_service", idle, "P0", 0, -1, 0, 0) // measured and empty, not missing
	check(got, "no_business_service", zero, "P0", 2, 70, 1, 0)
	check(got, "business_unit", unit, "P0", 2, 40, 2, 1)
	check(got, "no_business_unit", zero, "P0", 2, 70, 1, 0)
	if want := (3 + 3 + 1) * 5; len(got) != want {
		t.Errorf("%d rows, want %d", len(got), want)
	}
	for _, id := range []shared.ID{theirs, theirUnit} {
		if n := factCount(ctx, t, db, `SELECT count(*) FROM dash_open_day WHERE tenant_id = $1 AND subject_id = $2`, tenant.String(), id.String()); n != 0 {
			t.Errorf("%d rows of another organization's subject", n)
		}
	}
	theirRows := dayRows(ctx, t, db, other, at)
	check(theirRows, "organization", zero, "P0", 1, 300, 1, 0)
	check(theirRows, "business_service", theirs, "P0", 1, 300, 1, 0)

	t.Run("a second run replaces the day, other days stay", func(t *testing.T) {
		yesterday := at.AddDate(0, 0, -1)
		mustExec(t, db, `UPDATE dash_open_day SET day = $2::date WHERE tenant_id = $1`, tenant.String(), yesterday.Format(time.DateOnly))
		before := dayRows(ctx, t, db, tenant, yesterday)
		writeDay(ctx, t, repo, tenant, at)
		mustExec(t, db, `DELETE FROM business_services WHERE id = $1`, pay.String())
		mustExec(t, db, `UPDATE findings SET status = 'resolved', resolved_at = now() WHERE tenant_id = $1 AND priority_class = 'P1'`, tenant.String())
		factsBuilt(ctx, t, repo, tenant)
		later := at.Add(time.Second)
		if n := writeDay(ctx, t, repo, tenant, later); n != 30 {
			t.Errorf("wrote %d rows, want 30", n)
		}
		now := dayRows(ctx, t, db, tenant, later)
		if len(now) != 30 {
			t.Errorf("%d rows after the second run, want 30: the deleted service is gone from today", len(now))
		}
		check(now, "organization", zero, "P1", 0, -1, 3, 1)
		if r := now[dayKeyOf("organization", zero, "P0")]; r.takenAt.Sub(later).Abs() > time.Millisecond {
			t.Errorf("taken at %s, want %s", r.takenAt, later)
		}
		after := dayRows(ctx, t, db, tenant, yesterday)
		if fmt.Sprint(after) != fmt.Sprint(before) || len(after) != 35 {
			t.Errorf("yesterday changed: %v, was %v", after, before)
		}
	})

	t.Run("a missed day stays missing", func(t *testing.T) {
		writeDay(ctx, t, repo, tenant, at.AddDate(0, 0, 2))
		if rows := dayRows(ctx, t, db, tenant, at.AddDate(0, 0, 1)); len(rows) != 0 {
			t.Errorf("the day nobody counted has %d rows", len(rows))
		}
	})

	t.Run("days before the kept history go, of this organization only", func(t *testing.T) {
		for _, id := range []shared.ID{tenant, other} {
			for _, offset := range []int{-1, 0} {
				mustExec(t, db, `INSERT INTO dash_open_day (tenant_id, day, subject_kind, subject_id, priority_class, open_count,
						overdue, no_deadline, reachable, kev, assets, assets_with_owner, taken_at)
					VALUES ($1, dash_history_start() + $2::int, 'organization', $3, 'P0', 1, 0, 0, 0, 0, 1, 0, now())`,
					id.String(), offset, DashboardNoAssetID.String())
			}
		}
		writeDay(ctx, t, repo, tenant, at)
		old := `SELECT count(*) FROM dash_open_day WHERE tenant_id = $1 AND day <= dash_history_start()`
		if mine, their := factCount(ctx, t, db, old, tenant.String()), factCount(ctx, t, db, old, other.String()); mine != 1 || their != 2 {
			t.Errorf("old days left: %d (want 1, the first kept day), of the other organization %d (want 2)", mine, their)
		}
	})

	t.Run("deleting the organization removes its days only", func(t *testing.T) {
		if err := NewTenantRepository(&DB{DB: db}).Delete(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		all := `SELECT count(*) FROM dash_open_day WHERE tenant_id = $1`
		if mine, their := factCount(ctx, t, db, all, tenant.String()), factCount(ctx, t, db, all, other.String()); mine != 0 || their == 0 {
			t.Errorf("rows left: %d, of the other organization %d", mine, their)
		}
		// Deleted between the listing and its turn.
		if n := writeDay(ctx, t, repo, tenant, at); n != 0 {
			t.Errorf("wrote %d rows for a deleted organization", n)
		}
	})
}

// Two linked findings of one issue count once, in the open count and in the
// class the count puts them.
func TestDaySnapshot_LinkedFindings_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewDashboardFactsRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	asset := seedOwnedAsset(ctx, t, db, tenant, nil)
	find := func(class, ago string) shared.ID {
		return seedFactFinding(ctx, t, db, tenant, factFinding{asset: &asset, severity: "high", priority: class, status: "new",
			slaStatus: "on_track", source: "sca", detectedAgo: ago})
	}
	primary, member := find("P0", "10 days"), find("P1", "50 days")
	mustExec(t, db, `INSERT INTO finding_issue_links (tenant_id, primary_id, member_id, rule, basis, state)
		VALUES ($1, $2, $3, 'dast_same_check', '{asset}', 'active')`, tenant.String(), primary.String(), member.String())
	factsBuilt(ctx, t, repo, tenant)
	at := time.Now().UTC()
	writeDay(ctx, t, repo, tenant, at)
	rows := dayRows(ctx, t, db, tenant, at)
	p0, p1 := rows[dayKeyOf("organization", shared.ID{}, "P0")], rows[dayKeyOf("organization", shared.ID{}, "P1")]
	if p0.open != 1 || p0.oldest.Int64 != 10 || p1.open != 0 || p1.oldest.Valid {
		t.Errorf("P0 %+v, P1 %+v; want one open P0 of 10 days and nothing in P1", p0, p1)
	}
}

func TestDaySnapshot_Due_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewDashboardFactsRepository(&DB{DB: db})
	built, building := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	factsBuilt(ctx, t, repo, built)
	mustExec(t, db, `INSERT INTO dash_fact_status (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING`, building.String())
	due := func(at time.Time, id shared.ID) bool {
		t.Helper()
		ids, err := repo.DaySnapshotsDueForPlatform(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(ids, id)
	}
	day := time.Now().UTC().Truncate(24 * time.Hour)
	noon, closing := day.Add(12*time.Hour), day.Add(23*time.Hour+5*time.Minute)
	if due(noon, building) {
		t.Error("an organization whose facts are not built has no figures to store, not zeros")
	}
	if !due(noon, built) {
		t.Fatal("nothing is stored today: due")
	}
	writeDay(ctx, t, repo, built, noon)
	if due(noon.Add(time.Hour), built) {
		t.Error("due again during the day")
	}
	if !due(closing, built) {
		t.Error("the last hour takes the figures of the day's close")
	}
	writeDay(ctx, t, repo, built, closing)
	if due(closing.Add(10*time.Minute), built) {
		t.Error("due again in the last hour")
	}
	if !due(day.Add(24*time.Hour), built) {
		t.Error("a new day is due")
	}
}

// The day is the UTC day, whatever the zone of the database session.
func TestDaySnapshot_UTCDay_DB(t *testing.T) {
	ctx := context.Background()
	db := testdb.InZone(t, "Asia/Ho_Chi_Minh")
	repo := NewDashboardFactsRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	factsBuilt(ctx, t, repo, tenant)
	at := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC) // already 1 January there
	writeDay(ctx, t, repo, tenant, at)
	if rows := dayRows(ctx, t, db, tenant, at); len(rows) != 15 {
		t.Errorf("%d rows on 31 December UTC, want 15", len(rows))
	}
}

// A stored day says how many of its open findings were informational.
func TestDaySnapshot_InformationalApart_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewDashboardFactsRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	asset, foreign := seedOwnedAsset(ctx, t, db, tenant, nil), seedOwnedAsset(ctx, t, db, other, nil)
	add := func(of shared.ID, on *shared.ID, severity, class string) {
		seedFactFinding(ctx, t, db, of, factFinding{asset: on, severity: severity, priority: class, status: "confirmed",
			slaStatus: "not_applicable", source: "sca", detectedAgo: "2 days"})
	}
	add(tenant, &asset, "info", "")
	add(tenant, &asset, "info", "P3")
	add(tenant, &asset, "info", "P1") // ranked by exploitation: work
	add(tenant, &asset, "high", "P3")
	add(other, &foreign, "info", "")
	now := time.Now().UTC()
	factsBuilt(ctx, t, repo, tenant)
	writeDay(ctx, t, repo, tenant, now)

	var open, informational int
	if err := db.QueryRowContext(ctx, `SELECT SUM(open_count), SUM(informational) FROM dash_open_day
		WHERE tenant_id = $1 AND day = $2::date AND subject_kind = 'organization'`,
		tenant.String(), now.Format(time.DateOnly)).Scan(&open, &informational); err != nil {
		t.Fatal(err)
	}
	if open != 4 || informational != 2 {
		t.Errorf("open %d informational %d, want 4 and 2", open, informational)
	}
}
