package postgres

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The open findings of a group come from the dashboard facts once they are
// built, and are counted live before that. Both follow the same rules for
// the reader.

type groupFactsFixture struct {
	t                *testing.T
	ctx              context.Context
	db               *sql.DB
	repo             *AssetGroupRepository
	tenant           shared.ID
	group            shared.ID
	seen, unseen     shared.ID // assets of the group
	member, outsider shared.ID // users; both reach `seen` only
	heldFinding      shared.ID
}

func (f *groupFactsFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

func (f *groupFactsFixture) finding(tenant, asset shared.ID, source, status string) shared.ID {
	f.t.Helper()
	id := shared.NewID()
	f.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1, $2, $3, $4, 'test', 'm', 'high', $5, $6)`,
		id.String(), tenant.String(), asset.String(), source, shared.NewID().String(), status)
	return id
}

func (f *groupFactsFixture) asset(tenant shared.ID, name string) shared.ID {
	f.t.Helper()
	id := shared.NewID()
	f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'domain')`, id.String(), tenant.String(), name)
	return id
}

// newGroupFactsFixture: a group of two assets. `seen` has two scanner
// findings, one held finding and one pentest finding; `unseen` has three
// scanner findings. A third member is marked out of scope and has one finding.
// Another organization has findings of its own.
func newGroupFactsFixture(t *testing.T) *groupFactsFixture {
	t.Helper()
	db, ctx := openRegistryDB(t)
	f := &groupFactsFixture{t: t, ctx: ctx, db: db, repo: NewAssetGroupRepository(&DB{DB: db}), group: shared.NewID()}
	f.tenant = seedTestTenant(ctx, t, db)
	f.member = seedGroupsUser(ctx, t, db, "group-facts-member.test")
	f.outsider = seedGroupsUser(ctx, t, db, "group-facts-outsider.test")
	f.seen, f.unseen = f.asset(f.tenant, "seen.example.com"), f.asset(f.tenant, "unseen.example.com")
	f.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'facts')`, f.group.String(), f.tenant.String())
	for _, a := range []shared.ID{f.seen, f.unseen} {
		f.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, f.group.String(), a.String())
	}
	for _, u := range []shared.ID{f.member, f.outsider} {
		addTenantMember(ctx, t, db, f.tenant, u)
		f.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			u.String(), f.tenant.String(), f.seen.String())
	}
	for range 2 {
		f.finding(f.tenant, f.seen, "sast", "new")
	}
	for range 3 {
		f.finding(f.tenant, f.unseen, "sast", "new")
	}
	f.finding(f.tenant, f.seen, "sast", "resolved")
	f.heldFinding = f.finding(f.tenant, f.seen, "sast", "new")
	f.exec(`UPDATE findings SET verification_state = 'held' WHERE id = $1`, f.heldFinding.String())

	camp := shared.NewID()
	f.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'c')`, camp.String(), f.tenant.String())
	f.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`,
		f.tenant.String(), camp.String(), f.member.String())
	pentest := f.finding(f.tenant, f.seen, "pentest", "confirmed")
	f.exec(`UPDATE findings SET pentest_campaign_id = $2 WHERE id = $1`, pentest.String(), camp.String())

	hidden := f.asset(f.tenant, "hidden.example.com")
	f.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, f.group.String(), hidden.String())
	f.exec(`UPDATE assets SET out_of_scope_kind = 'retired', out_of_scope_since = now() WHERE id = $1`, hidden.String())
	f.exec(`UPDATE findings SET asset_out_of_scope = true WHERE id = $1`, f.finding(f.tenant, hidden, "sast", "new").String())

	other := seedTestTenant(ctx, t, db)
	f.finding(other, f.asset(other, "other.example.com"), "sast", "new")
	return f
}

func (f *groupFactsFixture) buildFacts() {
	f.t.Helper()
	if _, err := NewDashboardFactsRepository(&DB{DB: f.db}).RebuildTenant(f.ctx, f.tenant, 0); err != nil {
		f.t.Fatal(err)
	}
	f.exec(`DELETE FROM dash_dirty_assets WHERE tenant_id = $1`, f.tenant.String())
}

func (f *groupFactsFixture) as(user shared.ID, admin bool) context.Context {
	return shared.WithFindingViewer(f.ctx, shared.FindingViewer{UserID: user, Admin: admin})
}

// count returns the group's findings as the list shows them. The stats, the
// has_findings filter and the by-id read must agree with it.
func (f *groupFactsFixture) count(ctx context.Context, scope *shared.DataScope) int {
	f.t.Helper()
	list := func(has *bool) []*assetgroup.AssetGroup {
		filter := assetgroup.NewFilter().WithTenantID(f.tenant.String())
		filter.DataScope, filter.HasFindings = scope, has
		res, err := f.repo.List(ctx, filter, assetgroup.NewListOptions(), pagination.New(1, 20))
		if err != nil {
			f.t.Fatal(err)
		}
		return res.Data
	}
	all := list(nil)
	if len(all) != 1 {
		f.t.Fatalf("list shows %d groups, want 1", len(all))
	}
	n := all[0].FindingCount()
	for _, has := range []bool{true, false} {
		if matched := len(list(&has)) == 1; matched != (has == (n > 0)) {
			f.t.Errorf("has_findings=%v matched: %v, with a count of %d", has, matched, n)
		}
	}
	st, err := f.repo.GetStats(ctx, f.tenant, scope)
	if err != nil {
		f.t.Fatal(err)
	}
	if st.TotalFindings != int64(n) {
		f.t.Errorf("stats count %d findings, the list %d", st.TotalFindings, n)
	}
	if scope == nil {
		g, err := f.repo.GetByTenantAndID(ctx, f.tenant, f.group)
		if err != nil {
			f.t.Fatal(err)
		}
		if g.FindingCount() != n {
			f.t.Errorf("the group's own page counts %d findings, the list %d", g.FindingCount(), n)
		}
		if _, err := f.repo.GetByTenantAndID(ctx, shared.NewID(), f.group); !errors.Is(err, shared.ErrNotFound) {
			f.t.Errorf("another organization reads the group: %v, want not found", err)
		}
	}
	return n
}

func TestAssetGroupFindings_SameRulesFromFactsAndLive_DB(t *testing.T) {
	f := newGroupFactsFixture(t)
	restricted := func(u shared.ID) *shared.DataScope { return &shared.DataScope{TenantID: f.tenant, UserID: u} }
	for _, path := range []string{"live", "facts"} {
		if path == "facts" {
			f.buildFacts()
		}
		for _, c := range []struct {
			name  string
			ctx   context.Context
			scope *shared.DataScope
			want  int
		}{
			{"administrator: everything but the held finding", f.as(f.member, true), nil, 6},
			{"full access, on the campaign team", f.as(f.member, false), nil, 6},
			{"full access, not on the campaign team", f.as(f.outsider, false), nil, 5},
			{"limited scope, on the campaign team: own asset only", f.as(f.member, false), restricted(f.member), 3},
			{"limited scope, not on the campaign team", f.as(f.outsider, false), restricted(f.outsider), 2},
			{"limited scope, no viewer recorded: the scope's person", f.ctx, restricted(f.outsider), 2},
		} {
			if got := f.count(c.ctx, c.scope); got != c.want {
				t.Errorf("%s, %s: %d findings, want %d", path, c.name, got, c.want)
			}
		}
	}
}

func TestAssetGroupFindings_ReadFromFacts_DB(t *testing.T) {
	f := newGroupFactsFixture(t)
	f.buildFacts()
	admin := f.as(f.member, true)

	// The facts are what is read: a finding they do not know yet counts once
	// they are recomputed.
	f.finding(f.tenant, f.seen, "sast", "new")
	if got := f.count(admin, nil); got != 6 {
		t.Errorf("before the recount: %d, want 6 (the facts)", got)
	}
	f.buildFacts()
	if got := f.count(admin, nil); got != 7 {
		t.Errorf("after the recount: %d, want 7", got)
	}

	// The number the dashboards show.
	rows, err := NewDashboardWidgetRepository(&DB{DB: f.db}).CountOpen(f.ctx, dashboard.ReadScope{TenantID: f.tenant}, dashboard.WidgetFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Count != 7 {
		t.Errorf("dashboards count %+v, want 7", rows)
	}

	// Compliance results are not vulnerabilities.
	c := f.finding(f.tenant, f.seen, "sast", "new")
	f.exec(`UPDATE findings SET practice = 'compliance' WHERE id = $1`, c.String())
	f.buildFacts()
	if got := f.count(admin, nil); got != 7 {
		t.Errorf("with a compliance result: %d, want 7", got)
	}

	// A member that left and an asset that was deleted stop counting at once.
	f.exec(`DELETE FROM asset_group_members WHERE asset_group_id = $1 AND asset_id = $2`, f.group.String(), f.unseen.String())
	if got := f.count(admin, nil); got != 4 {
		t.Errorf("after a member left: %d, want 4", got)
	}
	f.exec(`UPDATE assets SET deleted_at = now() WHERE id = $1`, f.seen.String())
	if got := f.count(admin, nil); got != 0 {
		t.Errorf("after the asset was deleted: %d, want 0", got)
	}
}

// recountWaiting recomputes the assets a change marked, as the queue does.
func (f *groupFactsFixture) recountWaiting() {
	f.t.Helper()
	f.exec(`SELECT dash_recompute_asset(tenant_id, asset_id) FROM dash_dirty_assets WHERE tenant_id = $1 AND reasons & 1 = 1`, f.tenant.String())
	f.exec(`DELETE FROM dash_dirty_assets WHERE tenant_id = $1`, f.tenant.String())
}

// A finding leaves the count when it is held and comes back when it is
// released, without a full rebuild.
func TestAssetGroupFindings_HoldAndRelease_DB(t *testing.T) {
	f := newGroupFactsFixture(t)
	found := f.finding(f.tenant, f.seen, "sast", "new")
	f.buildFacts()
	admin := f.as(f.member, true)
	for _, step := range []struct {
		state string
		want  int
	}{{"held", 6}, {"verified", 7}} {
		f.exec(`UPDATE findings SET verification_state = $2 WHERE id = $1`, found.String(), step.state)
		f.recountWaiting()
		if got := f.count(admin, nil); got != step.want {
			t.Errorf("after the finding became %s: %d, want %d", step.state, got, step.want)
		}
	}

	// Linked with a held finding as the same issue, a real one still counts.
	f.exec(`INSERT INTO finding_issue_links (tenant_id, member_id, primary_id, rule) VALUES ($1, $2, $3, 'sast_overlap')`,
		f.tenant.String(), found.String(), f.heldFinding.String())
	f.buildFacts()
	if got := f.count(admin, nil); got != 7 {
		t.Errorf("a real finding linked with a held one: %d, want 7", got)
	}
}

func TestAssetGroupStats_SaysHowOldTheFindingsAre_DB(t *testing.T) {
	f := newGroupFactsFixture(t)
	asOf := func() *time.Time {
		t.Helper()
		st, err := f.repo.GetStats(f.ctx, f.tenant, nil)
		if err != nil {
			t.Fatal(err)
		}
		return st.FindingsAsOf
	}
	f.exec(`UPDATE dash_dirty_assets SET marked_at = now() - interval '1 hour' WHERE tenant_id = $1`, f.tenant.String())
	if at := asOf(); at != nil {
		t.Errorf("counted live, yet as of %v", at)
	}
	f.buildFacts()
	if at := asOf(); at != nil {
		t.Errorf("nothing waits, yet as of %v", at)
	}
	f.finding(f.tenant, f.seen, "sast", "new")
	if at := asOf(); at != nil {
		t.Errorf("a change of a moment ago is reported: %v", at)
	}
	f.exec(`UPDATE dash_dirty_assets SET marked_at = now() - interval '10 minutes' WHERE tenant_id = $1`, f.tenant.String())
	if at := asOf(); at == nil || time.Since(*at) < 9*time.Minute || time.Since(*at) > 11*time.Minute {
		t.Errorf("a change waits for 10 minutes, as of %v", at)
	}
}

func TestAssetGroupFindings_PlanReadsFacts_DB(t *testing.T) {
	f := newGroupFactsFixture(t)
	f.buildFacts()
	src, args := groupReadSource(f.as(f.member, true), nil, f.tenant.String(), true)
	plan := explainLines(f.ctx, t, f.db, assetGroupColumns+src+" WHERE ag.tenant_id = $1", args...)
	if !strings.Contains(plan, "dash_asset_state") {
		t.Errorf("the list does not read the facts:\n%s", plan)
	}
}
