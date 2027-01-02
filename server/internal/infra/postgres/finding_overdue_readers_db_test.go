package postgres

import (
	"context"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Every read that says "overdue" agrees and follows the date, whatever word
// the escalation job has stored: a deadline that passed a minute ago counts
// before the job runs, and a deadline moved ahead stops counting at once.
func TestOverdue_AllReadersAgree_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "overdue_readers", "../../../migrations")
	ctx := context.Background()
	tenant := seedTestTenant(ctx, t, db)
	asset := seedTestAsset(ctx, t, db, tenant)
	vulnID := shared.NewID().String()
	mustExec(t, db, `INSERT INTO vulnerabilities (id, cve_id, title) VALUES ($1, 'CVE-2026-0903', 'v')`, vulnID)

	ids := map[string]string{}
	for _, f := range []struct{ name, status, stored, due string }{
		{"late, not yet marked", "new", "on_track", "-1 minute"},
		{"late, marked", "confirmed", "overdue", "-40 days"},
		{"moved ahead, still marked", "new", "overdue", "10 days"},
		{"on time", "new", "on_track", "10 days"},
		{"fixed late", "resolved", "exceeded", "-40 days"},
		{"fixed, deadline passed since", "resolved", "on_track", "-2 days"},
	} {
		id := shared.NewID().String()
		ids[f.name] = id
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status,
				fingerprint, sla_status, sla_deadline, vulnerability_id, cve_id, resolved_at)
			VALUES ($1, $2, $3, 'sca', 't', 'm', 'high', $4::text, 'od-' || gen_random_uuid()::text, $5, NOW() + $6::interval, $7, 'CVE-2026-0903',
				CASE WHEN $4::text = 'resolved' THEN NOW() - INTERVAL '1 day' END)`,
			id, tenant.String(), asset.String(), f.status, f.stored, f.due, vulnID)
	}
	lateOpen := []string{ids["late, not yet marked"], ids["late, marked"]}
	slices.Sort(lateOpen)

	repo := NewFindingRepository(&DB{DB: db})
	dash := NewDashboardRepository(db)
	actor := filterspec.SystemActor(tenant, "overdue readers test")
	where := func(values map[string][]string) *filterspec.Where {
		t.Helper()
		spec, err := filterspec.ParseValues(values, vulnerability.FindingFields, filterspec.Options{})
		if err != nil {
			t.Fatal(err)
		}
		w, err := filterspec.Compile(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFields, actor)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	equal := func(name string, got, want int64) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}

	res, err := repo.ListWhere(ctx, where(map[string][]string{"state": {"open"}, "sla_status": {"overdue"}}), pagination.New(1, 50))
	if err != nil {
		t.Fatal(err)
	}
	listed := []string{}
	for _, f := range res.Data {
		listed = append(listed, f.ID().String())
		if f.ReportedSLAStatus() != vulnerability.SLAStatusOverdue {
			t.Errorf("listed finding %s reports %s", f.ID(), f.ReportedSLAStatus())
		}
	}
	slices.Sort(listed)
	if !slices.Equal(listed, lateOpen) {
		t.Errorf("sla_status=overdue lists %v, want %v", listed, lateOpen)
	}
	n, err := repo.CountWhere(ctx, where(map[string][]string{"state": {"open"}, "sla_status": {"on_track"}}))
	if err != nil {
		t.Fatal(err)
	}
	equal("open on_track count", n, 2)

	b, err := repo.GetSLABreakdownWhere(ctx, where(map[string][]string{"state": {"open"}}))
	if err != nil {
		t.Fatal(err)
	}
	equal("breakdown past due", b.PastDue, 2)
	equal("breakdown on track", b.OnTrack, 2)

	stats, err := repo.GetStatsWhere(ctx, where(map[string][]string{"state": {"open"}}))
	if err != nil {
		t.Fatal(err)
	}
	equal("filtered stats sla_breached", stats.SLABreached, 2)
	all, err := repo.GetStats(ctx, tenant, nil, vulnerability.FindingStatsFilter{})
	if err != nil {
		t.Fatal(err)
	}
	equal("stats sla_breached", all.SLABreached, 2)

	old, err := repo.Count(ctx, vulnerability.NewFindingFilter().WithTenantID(tenant).
		WithSLAStatuses(vulnerability.SLAStatusOverdue))
	if err != nil {
		t.Fatal(err)
	}
	equal("repository filter count", old, 2)

	figures, err := dash.GetOpenFigures(ctx, tenant, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	equal("open figures overdue", int64(figures.Overdue), 2)
	home, err := dash.GetAllStats(ctx, tenant, nil)
	if err != nil {
		t.Fatal(err)
	}
	equal("dashboard overdue", int64(home.Findings.Overdue), 2)
	exec, err := dash.GetExecutiveSummary(ctx, tenant, nil, nil, 30)
	if err != nil {
		t.Fatal(err)
	}
	equal("executive sla_breached", int64(exec.SLABreached), 2)

	cves, err := repo.ListCVEExposures(ctx, vulnerability.CVEListQuery{
		Where: where(map[string][]string{"state": {"open"}}), TenantID: tenant, AssetScope: actor.AssetScopeSQL,
		Options: vulnerability.CVEListOptions{Sort: vulnerability.CVEListSort{Key: vulnerability.CVEListSortRisk}, Page: 1, PerPage: 25}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cves.Data) != 1 {
		t.Fatalf("cve list rows = %d, want 1", len(cves.Data))
	}
	equal("cve list past_sla", cves.Data[0].PastSLA, 2)

	id, err := shared.IDFromString(vulnID)
	if err != nil {
		t.Fatal(err)
	}
	assets, err := repo.ListAffectedAssetsByVulnerabilityID(ctx, tenant, id, false, pagination.New(1, 10), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets.Data) != 1 || assets.Data[0].WorstSLAStatus != string(vulnerability.SLAStatusOverdue) {
		t.Errorf("affected asset worst SLA status: %+v", assets.Data)
	}
}

// A bare date of a deadline filter is a day of the organization's time zone:
// 18:00 UTC on the 9th is the 10th in Ho Chi Minh City.
func TestDeadlineFilter_ReadsADayInTheOrganizationZone_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "deadline_zone", "../../../migrations")
	ctx := context.Background()
	utc, local := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	mustExec(t, db, `UPDATE tenants SET settings = '{"general": {"timezone": "Asia/Ho_Chi_Minh"}}' WHERE id = $1`, local.String())
	repo := NewFindingRepository(&DB{DB: db})
	for _, c := range []struct {
		tenant shared.ID
		day    string
		want   int64
	}{{local, "2031-01-10", 1}, {local, "2031-01-09", 0}, {utc, "2031-01-09", 1}, {utc, "2031-01-10", 0}} {
		asset := seedTestAsset(ctx, t, db, c.tenant)
		id := shared.NewID().String()
		mustExec(t, db, `DELETE FROM findings WHERE tenant_id = $1`, c.tenant.String())
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint, sla_deadline)
			VALUES ($1, $2, $3, 'sca', 't', 'm', 'high', 'new', 'dz-' || gen_random_uuid()::text, '2031-01-09T18:00:00Z')`,
			id, c.tenant.String(), asset.String())
		spec, err := filterspec.ParseValues(map[string][]string{"sla_deadline_gte": {c.day}, "sla_deadline_lte": {c.day}},
			vulnerability.FindingFields, filterspec.Options{})
		if err != nil {
			t.Fatal(err)
		}
		w, err := filterspec.Compile(spec, vulnerability.FindingFields, filterspec.SystemActor(c.tenant, "deadline zone test"))
		if err != nil {
			t.Fatal(err)
		}
		n, err := repo.CountWhere(ctx, w)
		if err != nil {
			t.Fatal(err)
		}
		if n != c.want {
			t.Errorf("day %s (utc tenant %v): %d findings, want %d", c.day, c.tenant == utc, n, c.want)
		}
	}
}
