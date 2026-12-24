package scan_test

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/actscope"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	scandom "github.com/openctemio/openctem/server/pkg/domain/scan"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type editNoScope struct{}

func (editNoScope) ListActiveTargets(context.Context, string) ([]*scopedom.Target, error) {
	return nil, nil
}

type editCaller struct{}

// editFixture is an organization with two assets, a member who sees only the
// first (mine), an administrator who sees both, and a group for each case.
type editFixture struct {
	t                                            *testing.T
	db                                           *sql.DB
	svc                                          *scanapp.Service
	repo                                         scandom.Repository
	tenant, admin, member, owner, full           shared.ID
	groupMine, groupBoth, groupOther, groupEmpty shared.ID
	groupArchived                                shared.ID // mine, and an archived asset outside
	mine, other                                  string
}

func newEditFixture(t *testing.T) *editFixture {
	t.Helper()
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	raw, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	f := &editFixture{t: t, db: raw, tenant: shared.NewID(), admin: shared.NewID(), member: shared.NewID(), owner: shared.NewID(), full: shared.NewID(),
		groupMine: shared.NewID(), groupBoth: shared.NewID(), groupOther: shared.NewID(), groupEmpty: shared.NewID(), groupArchived: shared.NewID()}
	f.mine, f.other = "mine-"+f.tenant.String()[24:]+".example.com", "other-"+f.tenant.String()[24:]+".example.com"
	tid := f.tenant.String()
	f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, tid, "edit-"+tid)
	t.Cleanup(func() {
		_, _ = raw.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tid)
		_, _ = raw.ExecContext(context.Background(), `DELETE FROM users WHERE id IN ($1, $2, $3, $4)`, f.admin.String(), f.member.String(), f.owner.String(), f.full.String())
	})
	for id, role := range map[shared.ID][2]string{
		f.admin:  {"admin", "00000000-0000-0000-0000-000000000002"},
		f.member: {"member", "00000000-0000-0000-0000-000000000003"},
		f.owner:  {"owner", "00000000-0000-0000-0000-000000000001"},
		f.full:   {"member", "00000000-0000-0000-0000-000000000003"},
	} {
		f.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, $3)`, id.String(), id.String()+"@example.com", role[0])
		f.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, $3)`, id.String(), tid, role[0])
		f.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, id.String(), tid, role[1])
	}
	reader := shared.NewID().String()
	f.exec(`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level, has_full_data_access) VALUES ($1, $2, $3, 'Sees everything', 30, TRUE)`, reader, tid, "full-"+reader[:8])
	f.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, f.full.String(), tid, reader)
	mineID, otherID := shared.NewID().String(), shared.NewID().String()
	for id, name := range map[string]string{mineID: f.mine, otherID: f.other} {
		f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'high')`, id, tid, name)
	}
	archivedID := shared.NewID().String()
	f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality, status) VALUES ($1, $2, $3, 'domain', 'public', 'high', 'archived')`, archivedID, tid, "archived-"+tid[24:]+".example.com")
	f.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, f.member.String(), tid, mineID)
	for id, assets := range map[shared.ID][]string{f.groupMine: {mineID}, f.groupBoth: {mineID, otherID}, f.groupOther: {otherID}, f.groupEmpty: nil, f.groupArchived: {mineID, archivedID}} {
		f.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, $3)`, id.String(), tid, "g-"+id.String())
		for _, a := range assets {
			f.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, id.String(), a)
		}
	}
	db := &postgres.DB{DB: raw}
	enforcer := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		c, _ := ctx.Value(editCaller{}).(datascope.Caller)
		return c
	}, logger.NewNop())
	members := postgres.NewTenantRepository(db)
	enforcer.SetAdminLookup(func(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
		m, err := members.GetMembership(ctx, userID, tenantID)
		return err == nil && (m.IsOwner() || m.IsAdmin()), err
	})
	f.repo = postgres.NewScanRepository(db)
	f.svc = scanapp.NewScanEditorForTest(f.repo, postgres.NewAssetGroupRepository(db),
		actscope.New(enforcer, postgres.NewAssetRepository(db), editNoScope{}, postgres.NewVerifiedDomainNameRepository(db)))
	return f
}

func (f *editFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(context.Background(), q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

// key is a request with an API key of u, as the key middleware builds it: a
// key is never an administrator itself.
func (f *editFixture) key(u shared.ID) context.Context {
	return context.WithValue(context.Background(), editCaller{}, datascope.Caller{UserID: u.String(), APIKey: true})
}

func (f *editFixture) as(u shared.ID) context.Context {
	return context.WithValue(context.Background(), editCaller{}, datascope.Caller{UserID: u.String(), IsAdmin: u == f.admin})
}

// scan stores a daily scan of owner over the groups.
func (f *editFixture) scan(owner shared.ID, status string, groups ...shared.ID) string {
	f.t.Helper()
	id := shared.NewID().String()
	f.exec(`INSERT INTO scans (id, tenant_id, name, scan_type, scanner_name, asset_group_id, schedule_type, status, created_by)
		VALUES ($1::uuid, $2, 'scan ' || $1::text, 'single', 'httpx', $3, 'daily', $4, $5)`, id, f.tenant.String(), groups[0].String(), status, owner.String())
	for _, g := range groups[1:] {
		f.exec(`UPDATE scans SET asset_group_ids = array_append(COALESCE(asset_group_ids, '{}'), $2::uuid) WHERE id = $1`, id, g.String())
	}
	return id
}

// scheduled is what the scan's next scheduled run would be sent to: nobody is
// signed in, the scan's owner acts.
func (f *editFixture) scheduled(id string) (string, []string) {
	f.t.Helper()
	sc, err := f.svc.GetScan(context.Background(), f.tenant.String(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	got, err := f.svc.ResolveScanTargetsForTest(context.Background(), sc)
	if err != nil {
		f.t.Fatal(err)
	}
	return sc.ScannerName, got.Targets
}

func (f *editFixture) activate(u shared.ID, id string) error {
	_, err := f.svc.ActivateScan(f.as(u), f.tenant.String(), id)
	return err
}

// A scheduled run acts as the scan's owner, so a person with a limited data
// scope changes somebody else's scan only when every asset of its groups, the
// old and the new, is in their scope.
func TestEditGroupScan_LimitedDataScope_DB(t *testing.T) {
	f := newEditFixture(t)
	edit := func(ctx context.Context, id string, in scanapp.UpdateScanInput) error {
		in.TenantID, in.ScanID, in.ActorID = f.tenant.String(), id, f.member.String()
		_, err := f.svc.UpdateScan(ctx, in)
		return err
	}
	groups := func(ids ...shared.ID) *[]string {
		out := make([]string, 0, len(ids))
		for _, id := range ids {
			out = append(out, id.String())
		}
		return &out
	}
	member, admin := f.as(f.member), f.as(f.admin)
	noon := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	refused := map[string]struct {
		ctx context.Context
		id  string
		in  scanapp.UpdateScanInput
	}{
		"schedule of a scan with an asset outside": {member, f.scan(f.admin, "active", f.groupBoth), scanapp.UpdateScanInput{ScheduleType: "daily", ScheduleTime: &noon}},
		"name of a scan with an asset outside":     {member, f.scan(f.admin, "active", f.groupOther), scanapp.UpdateScanInput{Name: "renamed 0"}},
		"second group holds the asset outside":     {member, f.scan(f.admin, "active", f.groupMine, f.groupOther), scanapp.UpdateScanInput{Name: "renamed 1"}},
		"new group with an asset outside":          {member, f.scan(f.admin, "active", f.groupMine), scanapp.UpdateScanInput{AssetGroupIDs: groups(f.groupOther)}},
		"group without members, filled later":      {member, f.scan(f.admin, "active", f.groupMine, f.groupEmpty), scanapp.UpdateScanInput{Name: "renamed empty"}},
		"group with an archived asset outside":     {member, f.scan(f.admin, "active", f.groupArchived), scanapp.UpdateScanInput{Name: "renamed archived"}},
		"new group with an archived asset":         {member, f.scan(f.admin, "active", f.groupMine), scanapp.UpdateScanInput{AssetGroupIDs: groups(f.groupArchived)}},
		"new group without members":                {member, f.scan(f.admin, "active", f.groupMine), scanapp.UpdateScanInput{AssetGroupIDs: groups(f.groupMine, f.groupEmpty)}},
		"the member's API key":                     {f.key(f.member), f.scan(f.admin, "active", f.groupBoth), scanapp.UpdateScanInput{Name: "renamed 2"}},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			_, before := f.scheduled(tc.id)
			if err := edit(tc.ctx, tc.id, tc.in); !errors.Is(err, scanapp.ErrScanGroupsOutOfScope) || !errors.Is(err, shared.ErrForbidden) {
				t.Fatalf("edit = %v, want ErrScanGroupsOutOfScope (forbidden)", err)
			}
			if _, after := f.scheduled(tc.id); !slices.Equal(before, after) {
				t.Fatalf("the next run changed from %v to %v", before, after)
			}
		})
	}

	t.Run("somebody else's scan of assets in scope", func(t *testing.T) {
		id := f.scan(f.admin, "active", f.groupMine)
		if err := edit(member, id, scanapp.UpdateScanInput{Name: "renamed 3"}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("own scan: its runs keep to the owner's scope", func(t *testing.T) {
		id := f.scan(f.member, "active", f.groupMine)
		if err := edit(member, id, scanapp.UpdateScanInput{AssetGroupIDs: groups(f.groupBoth)}); err != nil {
			t.Fatal(err)
		}
		if _, got := f.scheduled(id); !slices.Equal(got, []string{f.mine}) {
			t.Fatalf("next run goes to %v, want only %s", got, f.mine)
		}
	})
	// A key of a person who sees the whole organization changes scans like
	// that person: automation of administrators keeps working.
	for who, u := range map[string]shared.ID{"owner": f.owner, "administrator": f.admin, "full data access": f.full} {
		t.Run("API key of a person: "+who, func(t *testing.T) {
			id := f.scan(f.member, "paused", f.groupOther, f.groupEmpty)
			if err := edit(f.key(u), id, scanapp.UpdateScanInput{AssetGroupIDs: groups(f.groupBoth)}); err != nil {
				t.Fatalf("edit: %v", err)
			}
			if _, err := f.svc.ActivateScan(f.key(u), f.tenant.String(), id); err != nil {
				t.Fatalf("activate: %v", err)
			}
		})
	}
	t.Run("own scan of a group without members", func(t *testing.T) {
		if err := edit(member, f.scan(f.member, "active", f.groupEmpty), scanapp.UpdateScanInput{Name: "renamed own empty"}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("administrator", func(t *testing.T) {
		id := f.scan(f.member, "active", f.groupMine)
		if err := edit(admin, id, scanapp.UpdateScanInput{AssetGroupIDs: groups(f.groupOther)}); err != nil {
			t.Fatal(err)
		}
	})
}

// Turning a scan on again starts its owner's runs, so it follows the same
// rule. A clone and its runs belong to the person who cloned it.
func TestActivateAndCloneGroupScan_LimitedDataScope_DB(t *testing.T) {
	f := newEditFixture(t)
	id := f.scan(f.admin, "paused", f.groupOther)
	if err := f.activate(f.member, id); !errors.Is(err, scanapp.ErrScanGroupsOutOfScope) {
		t.Fatalf("activate = %v, want ErrScanGroupsOutOfScope", err)
	}
	if sc, err := f.svc.GetScan(context.Background(), f.tenant.String(), id); err != nil || sc.Status != scandom.StatusPaused {
		t.Fatalf("status %v (%v), want paused", sc.Status, err)
	}
	if err := f.activate(f.admin, id); err != nil {
		t.Fatalf("administrator: %v", err)
	}
	if err := f.activate(f.member, f.scan(f.admin, "paused", f.groupMine)); err != nil {
		t.Fatalf("assets in scope: %v", err)
	}
	// Direct targets: somebody else's scan of an asset outside the scope stays
	// paused for the member; a target without a scope entry is refused by the
	// run, not when an administrator turns the scan on.
	direct := func(target string) string {
		id := f.scan(f.admin, "paused", f.groupMine)
		f.exec(`UPDATE scans SET targets = ARRAY[$2], asset_group_id = NULL, asset_group_ids = '{}' WHERE id = $1`, id, target)
		return id
	}
	if err := f.activate(f.member, direct(f.other)); !errors.Is(err, scanapp.ErrScanGroupsOutOfScope) {
		t.Fatalf("activate direct target outside = %v, want ErrScanGroupsOutOfScope", err)
	}
	for who, ctx := range map[string]context.Context{"session": f.as(f.admin), "key": f.key(f.admin)} {
		for _, target := range []string{f.other, "no-entry.example.org"} {
			if _, err := f.svc.ActivateScan(ctx, f.tenant.String(), direct(target)); err != nil {
				t.Fatalf("administrator, %s, activate a scan of %s: %v", who, target, err)
			}
		}
	}
	clone, err := f.svc.CloneScan(f.as(f.member), f.tenant.String(), f.scan(f.admin, "active", f.groupBoth), "clone", f.member.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, got := f.scheduled(clone.ID.String()); !slices.Equal(got, []string{f.mine}) {
		t.Fatalf("the clone's next run goes to %v, want only %s", got, f.mine)
	}
}
