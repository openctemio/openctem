package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/easmchange"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type changeDays struct {
	t      *testing.T
	ctx    context.Context
	repo   *EASMChangeRepository
	dns    *EASMDNSRepository
	db     *DB
	tenant shared.ID
	today  time.Time
}

// noon is 12:00 UTC n days before today.
func (f *changeDays) noon(n int) time.Time { return f.today.AddDate(0, 0, -n).Add(12 * time.Hour) }

func (f *changeDays) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

func (f *changeDays) asset(name string) shared.ID {
	return seedNamedAsset(f.ctx, f.t, f.dns, f.tenant, name, "domain", "active")
}

// exposures records n lookalike exposures on asset, one per second up to at.
func (f *changeDays) exposures(asset shared.ID, n int, at time.Time) {
	f.exec(`INSERT INTO exposure_events (tenant_id, asset_id, event_type, severity, state, title, fingerprint, source, first_seen_at)
		SELECT $1, $2, 'lookalike_domain', 'low', 'active', 'lookalike ' || g, gen_random_uuid()::text, 'easm_dns',
		       $3::timestamptz - make_interval(secs => g)
		FROM generate_series(0, $4 - 1) g`, f.tenant.String(), asset.String(), at, n)
}

func newChangeDays(t *testing.T) *changeDays {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	return &changeDays{
		t: t, ctx: ctx, db: db, repo: NewEASMChangeRepository(db), dns: NewEASMDNSRepository(db),
		tenant: seedTestTenant(ctx, t, sqlDB),
		today:  time.Now().UTC().Truncate(24 * time.Hour),
	}
}

func (f *changeDays) week() easmchange.Query {
	return easmchange.Query{From: f.today.AddDate(0, 0, -7), To: time.Now().UTC(), Limit: 50, Grouped: true}
}

// A group folds the changes of one UTC day, and paging through groups repeats
// none and loses none, also past a group larger than one read.
func TestEASMChangesGroupedByDay(t *testing.T) {
	f := newChangeDays(t)
	a, b := f.asset("a.example.com"), f.asset("b.example.com")
	f.exposures(a, 450, f.noon(1))
	f.exposures(a, 2, f.noon(2))
	f.exposures(b, 1, f.noon(3))

	q := f.week()
	q.Limit = 1
	var got []string
	for range 6 {
		page, err := f.repo.ListChanges(f.ctx, f.tenant, nil, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range page.Groups {
			got = append(got, fmt.Sprintf("%s %s %d", g.Latest.At.UTC().Format(time.DateOnly), g.Latest.AssetName, g.Count))
		}
		if page.NextCursor == "" {
			break
		}
		q.Cursor = page.NextCursor
	}
	day := func(n int) string { return f.noon(n).Format(time.DateOnly) }
	want := []string{day(1) + " a.example.com 450", day(2) + " a.example.com 2", day(3) + " b.example.com 1"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("groups = %v, want %v", got, want)
	}
}

// The totals come from the stored days for a reader of the whole organization.
// A day not stored is counted when read. A scoped reader, and a reader who
// asks for discovered assets too, never get the stored totals.
func TestEASMChangesStoredTotals(t *testing.T) {
	f := newChangeDays(t)
	a := f.asset("a.example.com")
	f.exposures(a, 3, f.noon(1))
	f.exposures(a, 2, f.noon(2))
	f.exec(`INSERT INTO surface_change_days (tenant_id, day, kind, count) VALUES ($1, $2, 'exposure_new', 1000)`,
		f.tenant.String(), f.noon(2).Format(time.DateOnly))

	total := func(ctx context.Context, scope *shared.DataScope) int {
		t.Helper()
		page, err := f.repo.ListChanges(ctx, f.tenant, scope, f.week())
		if err != nil {
			t.Fatal(err)
		}
		if page.Total != page.Counts[easmchange.KindExposureNew] {
			t.Fatalf("total %d, counts %v", page.Total, page.Counts)
		}
		return page.Total
	}
	if got := total(f.ctx, nil); got != 1003 {
		t.Errorf("whole organization = %d, want 1003 (stored day + counted days)", got)
	}
	if got := total(shared.WithDiscoveredAssets(f.ctx), nil); got != 5 {
		t.Errorf("with discovered assets = %d, want 5", got)
	}
	user := seedUser(f.ctx, t, f.db)
	scope := &shared.DataScope{TenantID: f.tenant, UserID: user}
	if got := total(f.ctx, scope); got != 0 {
		t.Errorf("member without assets = %d, want 0", got)
	}
	f.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, user.String(), f.tenant.String(), a.String())
	if got := total(f.ctx, scope); got != 5 {
		t.Errorf("scoped member = %d, want 5", got)
	}
}

// A read that cannot finish in its time limit says so.
func TestEASMChangesTooSlow(t *testing.T) {
	f := newChangeDays(t)
	lock, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback() }()
	if _, err := lock.ExecContext(f.ctx, `LOCK TABLE asset_change_events IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 15*time.Second)
	defer cancel()
	start := time.Now()
	_, err = f.repo.ListChanges(ctx, f.tenant, nil, f.week())
	if !errors.Is(err, shared.ErrQueryTimeout) {
		t.Fatalf("after %s: err = %v, want a query timeout", time.Since(start).Round(time.Second), err)
	}
}

// Opening a group reads the changes of its day only.
func TestEASMChangeGroupOfOneDay(t *testing.T) {
	f := newChangeDays(t)
	a := f.asset("a.example.com")
	f.exposures(a, 3, f.noon(1))
	f.exposures(a, 2, f.noon(2))

	q := f.week()
	q.Grouped = false
	q.Group = &easmchange.GroupKey{Kind: easmchange.KindExposureNew, Detail: "lookalike_domain",
		AssetID: a.String(), Day: f.noon(2).Format(time.DateOnly)}
	page, err := f.repo.ListChanges(f.ctx, f.tenant, nil, q)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || page.Total != 5 {
		t.Fatalf("items = %d, total = %d, want the 2 of that day and 5 in the window", len(page.Items), page.Total)
	}
}

// The daily job stores what counting finds, for its organization only, and an
// organization stays due until yesterday is stored.
func TestEASMChangeDaysWritten(t *testing.T) {
	f := newChangeDays(t)
	other := newChangeDays(t)
	f.exposures(f.asset("a.example.com"), 3, f.noon(1))
	other.exposures(other.asset("b.example.com"), 4, other.noon(1))

	due := func() bool {
		t.Helper()
		ids, err := f.repo.ChangeDaysDueForPlatform(f.ctx, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(ids, f.tenant)
	}
	if !due() {
		t.Fatal("an organization without stored days is due")
	}
	for range 2 {
		if err := f.repo.WriteChangeDays(f.ctx, f.tenant, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if due() {
		t.Fatal("stored yesterday, still due")
	}
	var days, sum, others int
	if err := f.db.QueryRowContext(f.ctx, `SELECT count(DISTINCT day), sum(count) FROM surface_change_days WHERE tenant_id = $1`,
		f.tenant.String()).Scan(&days, &sum); err != nil {
		t.Fatal(err)
	}
	if err := f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM surface_change_days WHERE tenant_id = $1`,
		other.tenant.String()).Scan(&others); err != nil {
		t.Fatal(err)
	}
	if days != changeDaysKept || sum != 3 || others != 0 {
		t.Fatalf("days = %d, sum = %d, other organization = %d rows", days, sum, others)
	}
	page, err := f.repo.ListChanges(f.ctx, f.tenant, nil, f.week())
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 {
		t.Fatalf("total from stored days = %d, want 3", page.Total)
	}
}

// The list, the count made when read and the stored day totals follow one rule:
// every exposure type on an attributed asset or on none, nothing of an asset
// waiting for review or rejected, no false positive, and a host that came back
// is returned, not added.
func TestEASMChangesListLiveAndStoredAgree(t *testing.T) {
	f := newChangeDays(t)
	at := f.noon(1)
	exposure := func(asset any, typ, state string) {
		f.exec(`INSERT INTO exposure_events (tenant_id, asset_id, event_type, severity, state, title, fingerprint, source, first_seen_at)
			VALUES ($1, $2, $3, 'high', $4, $3, gen_random_uuid()::text, 'test', $5)`, f.tenant.String(), asset, typ, state, at)
	}
	history := func(asset shared.ID, change string) {
		f.exec(`INSERT INTO asset_state_history (tenant_id, asset_id, change_type, source, changed_at)
			VALUES ($1, $2, $3, 'scan', $4)`, f.tenant.String(), asset.String(), change, at)
	}
	ours := f.asset("www.example.com")
	for _, typ := range []string{"dangling_cname", "certificate_expiring", "domain_expiring", "dns_change", "misconfiguration", "ssl_issue"} {
		exposure(ours.String(), typ, "active")
	}
	exposure(ours.String(), "misconfiguration", "false_positive")
	exposure(nil, "lookalike_domain", "active")
	history(f.asset("back.example.com"), "recovered")
	history(f.asset("new.example.com"), "appeared")
	for name, state := range map[string]string{"maybe.example.net": "needs_review", "notours.example.net": "rejected"} {
		out := f.asset(name)
		seedAttribution(f.ctx, t, f.db.DB, f.tenant, out.String(), state, at)
		exposure(out.String(), "dangling_cname", "active")
		history(out, "appeared")
	}

	want := map[easmchange.Kind]int{
		easmchange.KindDNSDangling: 1, easmchange.KindCertExpiring: 1, easmchange.KindDomainExpiring: 1,
		easmchange.KindDNSChanged: 1, easmchange.KindExposureNew: 3,
		easmchange.KindHostReturned: 1, easmchange.KindHostAdded: 1,
	}
	check := func(what string, got map[easmchange.Kind]int) {
		t.Helper()
		for _, k := range easmchange.AllKinds() {
			if got[k] != want[k] {
				t.Errorf("%s: %s = %d, want %d", what, k, got[k], want[k])
			}
		}
	}
	q := f.week()
	q.Grouped = false
	list := func(q easmchange.Query) *easmchange.Page {
		t.Helper()
		page, err := f.repo.ListChanges(f.ctx, f.tenant, nil, q)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	page := list(q)
	items := map[easmchange.Kind]int{}
	for _, c := range page.Items {
		items[c.Kind]++
	}
	check("list", items)
	for k, n := range want {
		one := q
		one.Kinds = []easmchange.Kind{k}
		if got := len(list(one).Items); got != n {
			t.Errorf("list of %s alone = %d, want %d", k, got, n)
		}
	}
	live, _, err := f.repo.CountChanges(f.ctx, f.tenant, nil, q.From, q.To)
	if err != nil {
		t.Fatal(err)
	}
	check("live count", live)

	if err := f.repo.WriteChangeDays(f.ctx, f.tenant, time.Now()); err != nil {
		t.Fatal(err)
	}
	var stored int
	if err := f.db.QueryRowContext(f.ctx, `SELECT sum(count) FROM surface_change_days WHERE tenant_id = $1`,
		f.tenant.String()).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 9 {
		t.Errorf("stored total = %d, want 9", stored)
	}
	check("stored count", list(q).Counts)
}
