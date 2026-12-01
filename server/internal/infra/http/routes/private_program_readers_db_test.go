package routes

// The assets of a private bug-bounty program (and their findings) are seen
// only by the program's members and the organization's owners (RFC-065
// §15.3). Every reader below once skipped that rule for an administrator or
// for a member whose scope rows name the asset; each test seeds a private
// program with a hidden asset and checks the reader over a migrated database
// with the real enforcer, for an administrator who is not a member, a scoped
// member, and (as a control) an owner or a program member.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	easmapp "github.com/openctemio/openctem/server/internal/app/easm"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

type privProgHarness struct {
	t   *testing.T
	db  *sql.DB
	pdb *postgres.DB
	enf *datascope.Enforcer

	tenant, program, programGroup string
	admin, scoped, member, owner  string
	hidden, visible               string // a private program asset, an ordinary asset
}

type privProgOwnerKey struct{}

// ppAs is a request context for user (the enforcer reads it like the auth
// middleware's values).
func (h *privProgHarness) ppAs(user string, admin, owner bool) context.Context {
	ctx := context.WithValue(context.Background(), middleware.UserIDKey, user)
	ctx = context.WithValue(ctx, middleware.TenantIDKey, h.tenant)
	ctx = context.WithValue(ctx, middleware.IsAdminKey, admin)
	return context.WithValue(ctx, privProgOwnerKey{}, owner)
}

func (h *privProgHarness) exec(q string, args ...any) {
	h.t.Helper()
	if _, err := h.db.ExecContext(context.Background(), q, args...); err != nil {
		h.t.Fatalf("seed %q: %v", q, err)
	}
}

func newPrivProgHarness(t *testing.T) *privProgHarness {
	t.Helper()
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set to a test database; skipping private program reader DB test")
	}
	sqldb, err := sql.Open("postgres", dbURL)
	if err != nil {
		testdb.Skipf(t, "open db: %v", err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })
	if err := sqldb.PingContext(context.Background()); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	id := func() string { return shared.NewID().String() }
	h := &privProgHarness{t: t, db: sqldb, pdb: &postgres.DB{DB: sqldb},
		tenant: id(), program: id(), programGroup: id(),
		admin: id(), scoped: id(), member: id(), owner: id(),
		hidden: id(), visible: id()}
	h.enf = datascope.New(postgres.NewDataScopeRepository(h.pdb), func(ctx context.Context) datascope.Caller {
		owner, _ := ctx.Value(privProgOwnerKey{}).(bool)
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx), IsOwner: owner}
	}, logger.NewNop())

	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, h.tenant, "pp-"+h.tenant)
	users := []string{h.admin, h.scoped, h.member, h.owner}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = sqldb.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, h.tenant)
		for _, u := range users {
			_, _ = sqldb.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, u)
		}
	})
	for _, u := range users {
		h.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'pp')`, u, u+"@pp.test")
	}
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'pp-program', $3)`, h.programGroup, h.tenant, "pp-"+h.programGroup)
	h.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, h.programGroup, h.member)
	h.exec(`INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility, group_id) VALUES ($1, $2, 'pp-p', repeat('a', 64), 'private', $3)`,
		h.program, h.tenant, h.programGroup)
	h.asset(h.hidden, "pp-hidden-"+h.hidden[:8]+".example.com", "domain", true)
	h.asset(h.visible, "pp-visible-"+h.visible[:8]+".example.com", "domain", false)
	// The scoped member's rows name both assets; the program member sees
	// every asset (an administrator of the program's group).
	for _, a := range []string{h.hidden, h.visible} {
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			h.scoped, h.tenant, a)
	}
	return h
}

// asset seeds an asset; a program-only one is linked to the private program.
func (h *privProgHarness) asset(id, name, typ string, programOnly bool) {
	h.t.Helper()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, program_only) VALUES ($1, $2, $3, $4, $5)`,
		id, h.tenant, name, typ, programOnly)
	if programOnly {
		h.exec(`INSERT INTO asset_program_links (tenant_id, asset_id, program_id, source) VALUES ($1, $2, $3, 'program_manual')`,
			h.tenant, id, h.program)
	}
}

func (h *privProgHarness) assetService() *assetapp.AssetService {
	svc := assetapp.NewAssetService(postgres.NewAssetRepository(h.pdb), logger.NewNop())
	svc.SetDataScope(h.enf)
	return svc
}

type privProgAttrReader struct{}

func (privProgAttrReader) Get(context.Context, shared.ID, string) (*postgres.AttributionView, bool, error) {
	return &postgres.AttributionView{}, false, nil
}

func (privProgAttrReader) SaveDecision(context.Context, shared.ID, string, attribution.State, string) (bool, error) {
	return false, nil
}

type privProgGate struct{}

func (privProgGate) ActiveCheckBlocked(context.Context, shared.ID, []string) (map[string]attribution.State, error) {
	return nil, nil
}

type privProgCerts struct{ st easmapp.CertStanding }

func (c privProgCerts) CertificateStandings(_ context.Context, _ shared.ID, ids []shared.ID) (map[string]easmapp.CertStanding, error) {
	return map[string]easmapp.CertStanding{ids[0].String(): c.st}, nil
}

// The certificate attribution panel names only the endpoints the caller may
// see: a private program endpoint is dropped for an administrator who is not
// a member and for a member whose scope rows name it.
func TestPrivateProgram_CertificateAttributionPanel_DB(t *testing.T) {
	h := newPrivProgHarness(t)
	cert := shared.NewID().String()
	h.asset(cert, "pp-cert-"+cert[:8], "certificate", false)
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		h.scoped, h.tenant, cert)
	hiddenName := "pp-hidden-" + h.hidden[:8] + ".example.com:443"
	st := easmapp.CertStanding{Standing: easmapp.CertStandingInScope, EndpointCount: 2,
		Endpoints: []easmapp.CertEndpoint{{AssetID: h.visible, Name: "pp-visible:443"}, {AssetID: h.hidden, Name: hiddenName}}}
	hd := handler.NewAssetAttributionHandler(privProgAttrReader{}, h.assetService(), logger.NewNop())
	hd.SetCertificateReader(privProgCerts{st: st})
	hd.SetActiveGate(privProgGate{})
	get := func(ctx context.Context) string {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/assets/"+cert+"/attribution", nil)
		req.SetPathValue("id", cert)
		hd.Get(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("attribution = %d (%.200s)", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	for name, ctx := range map[string]context.Context{
		"admin, not a member": h.ppAs(h.admin, true, false),
		"scoped member":       h.ppAs(h.scoped, false, false),
	} {
		body := get(ctx)
		if strings.Contains(body, h.hidden) || strings.Contains(body, hiddenName) {
			t.Errorf("%s: the panel named the private program endpoint: %.400s", name, body)
		}
		if !strings.Contains(body, h.visible) {
			t.Errorf("%s: the visible endpoint is missing: %.400s", name, body)
		}
	}
	if body := get(h.ppAs(h.owner, true, true)); !strings.Contains(body, h.hidden) {
		t.Errorf("owner: the private program endpoint is missing: %.400s", body)
	}
}

// Bulk sync (and every by-id read keyed on an asset the route guard does
// not see) answers 404 for a private program asset to an administrator who
// is not a member and to a scoped member; the owner reads it.
func TestPrivateProgram_ByIDReadAndBulkSync_DB(t *testing.T) {
	h := newPrivProgHarness(t)
	svc := h.assetService()
	for name, ctx := range map[string]context.Context{
		"admin, not a member": h.ppAs(h.admin, true, false),
		"scoped member":       h.ppAs(h.scoped, false, false),
	} {
		if _, err := svc.GetAssetInCallerScope(ctx, h.tenant, h.hidden); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("%s: hidden asset err = %v, want ErrNotFound", name, err)
		}
		if _, err := svc.GetAssetInCallerScope(ctx, h.tenant, h.visible); err != nil {
			t.Errorf("%s: visible asset: %v", name, err)
		}
		if _, err := svc.ExplainRisk(ctx, h.tenant, h.hidden); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("%s: risk of hidden asset err = %v, want ErrNotFound", name, err)
		}
	}
	if _, err := svc.GetAssetInCallerScope(h.ppAs(h.owner, true, true), h.tenant, h.hidden); err != nil {
		t.Errorf("owner: %v", err)
	}
}

// A group's membership history leaves out a private program asset for an
// administrator who is not a member (the unrestricted scope still filters).
func TestPrivateProgram_GroupHistory_DB(t *testing.T) {
	h := newPrivProgHarness(t)
	group := shared.NewID().String()
	h.exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'pp-group')`, group, h.tenant)
	for _, a := range []string{h.hidden, h.visible} {
		h.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, group, a)
		h.exec(`INSERT INTO asset_group_member_history (tenant_id, asset_group_id, asset_id, asset_name, action, source, reason)
			SELECT $1, $2, $3, name, 'joined', 'manual', 'added' FROM assets WHERE id = $3`, h.tenant, group, a)
	}
	repo := postgres.NewAssetGroupRepository(h.pdb)
	svc := assetapp.NewAssetGroupService(repo, logger.NewNop())
	svc.SetDataScope(h.enf)
	svc.SetRuleStore(repo, postgres.NewAssetRepository(h.pdb))
	gid, _ := shared.IDFromString(group)
	ids := func(ctx context.Context) map[string]bool {
		res, err := svc.ListGroupHistory(ctx, h.tenant, gid, 1, 50)
		if err != nil {
			t.Fatalf("history: %v", err)
		}
		out := map[string]bool{}
		for _, e := range res.Data {
			out[e.AssetID.String()] = true
		}
		return out
	}
	for name, ctx := range map[string]context.Context{
		"admin, not a member": h.ppAs(h.admin, true, false),
		"scoped member":       h.ppAs(h.scoped, false, false),
	} {
		got := ids(ctx)
		if got[h.hidden] || !got[h.visible] {
			t.Errorf("%s: history assets = %v, want the visible asset only", name, got)
		}
	}
	if got := ids(h.ppAs(h.owner, true, true)); !got[h.hidden] {
		t.Errorf("owner: history assets = %v, want the hidden asset too", got)
	}
}

// The source precedence preview reads only the caller's assets: an asset_id
// that is a private program asset answers 404, and the organization-wide
// preview leaves it out.
func TestPrivateProgram_ReconciliationPreview_DB(t *testing.T) {
	h := newPrivProgHarness(t)
	now := time.Now().Add(-time.Hour)
	for _, a := range []string{h.hidden, h.visible} {
		h.exec(`INSERT INTO asset_attribute_sources (tenant_id, asset_id, attribute, source_kind, source_name, value, observed_at)
			VALUES ($1, $2, 'criticality', 'scan', 'pp', 'high', $3)`, h.tenant, a, now)
	}
	svc := h.assetService()
	svc.SetAttributeSources(postgres.NewAssetAttributeSourceRepository(h.pdb), nil)
	svc.SetAttributeSourceLister(postgres.NewAssetChangeEventRepository(h.pdb))
	tid, _ := shared.IDFromString(h.tenant)
	hid, _ := shared.IDFromString(h.hidden)
	vid, _ := shared.IDFromString(h.visible)
	for name, ctx := range map[string]context.Context{
		"admin, not a member": h.ppAs(h.admin, true, false),
		"scoped member":       h.ppAs(h.scoped, false, false),
	} {
		if _, err := svc.PreviewReconciliationPolicy(ctx, tid, assetdom.ReconciliationPolicy{}, &hid); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("%s: preview of hidden asset err = %v, want ErrNotFound", name, err)
		}
		if _, err := svc.PreviewReconciliationPolicy(ctx, tid, assetdom.ReconciliationPolicy{}, &vid); err != nil {
			t.Errorf("%s: preview of visible asset: %v", name, err)
		}
		pv, err := svc.PreviewReconciliationPolicy(ctx, tid, assetdom.ReconciliationPolicy{}, nil)
		if err != nil || pv.ScannedAssets != 1 {
			t.Errorf("%s: org preview scanned %+v (err %v), want the visible asset only", name, pv, err)
		}
	}
	pv, err := svc.PreviewReconciliationPolicy(h.ppAs(h.owner, true, true), tid, assetdom.ReconciliationPolicy{}, nil)
	if err != nil || pv.ScannedAssets != 2 {
		t.Errorf("owner: org preview scanned %+v (err %v), want both", pv, err)
	}
}

func (h *privProgHarness) exists(id string) bool {
	var n int
	_ = h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM assets WHERE id = $1`, id).Scan(&n)
	return n == 1
}

func (h *privProgHarness) pendingReview(keep, merge string) bool {
	var n int
	_ = h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM asset_dedup_review
		WHERE tenant_id = $1 AND keep_asset_id = $2 AND $3::uuid = ANY(merge_asset_ids) AND status = 'pending' AND reason = $4`,
		h.tenant, keep, merge, assetdom.DuplicateReasonProgramScope).Scan(&n)
	return n == 1
}

// An automatic merge never folds a private program asset into an ordinary
// one (or the other way): the canonical-name merge and the repository merge
// hold the pair and raise a duplicate review for a person.
func TestPrivateProgram_AutoMergeAcrossProgramScope_DB(t *testing.T) {
	h := newPrivProgHarness(t)
	ctx := context.Background()
	tid, _ := shared.IDFromString(h.tenant)

	// Canonical names: the hidden asset's canonical name is held by an
	// ordinary asset of the same type.
	canon := postgres.NewAssetCanonicalRepository(h.pdb)
	var hiddenName, visibleName string
	_ = h.db.QueryRowContext(ctx, `SELECT name FROM assets WHERE id = $1`, h.hidden).Scan(&hiddenName)
	_ = h.db.QueryRowContext(ctx, `SELECT name FROM assets WHERE id = $1`, h.visible).Scan(&visibleName)
	done, err := canon.Merge(ctx, tid,
		postgres.CanonicalAsset{ID: h.hidden, Type: "domain", Name: hiddenName},
		postgres.CanonicalAsset{ID: h.visible, Type: "domain", Name: visibleName})
	if done || !errors.Is(err, assetdom.ErrMergeHeldForReview) {
		t.Fatalf("canonical merge across program scope = %v, %v; want held for review", done, err)
	}
	if !h.exists(h.hidden) || !h.exists(h.visible) {
		t.Fatal("a held merge deleted an asset")
	}
	if !h.pendingReview(h.visible, h.hidden) {
		t.Error("no program_scope review was raised for the held canonical merge")
	}

	// Repository identity: two repository assets of one repository, the
	// newer one private program only.
	older, newer := shared.NewID().String(), shared.NewID().String()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, created_at) VALUES ($1, $2, 'pp-org/repo-a', 'repository', now() - interval '1 day')`, older, h.tenant)
	h.asset(newer, "pp-org/repo-b", "repository", true)
	for _, a := range []string{older, newer} {
		h.exec(`INSERT INTO asset_repositories (asset_id, repo_id, web_url) VALUES ($1, 'pp-42', 'https://git.pp.example/pp-org/repo')`, a)
	}
	rep, err := postgres.NewRepositoryMergeRepository(h.pdb).MergeDuplicateRepositories(ctx, tid, true, false)
	if err != nil {
		t.Fatalf("repository merge: %v", err)
	}
	if rep.AssetsMerged != 0 || rep.RefusedGroups != 1 || len(rep.MergeDetails) != 1 || rep.MergeDetails[0].Refused != postgres.RefusedProgramScope {
		t.Fatalf("repository merge report = %+v, want the group refused for program scope", rep)
	}
	if !h.exists(older) || !h.exists(newer) || !h.pendingReview(older, newer) {
		t.Error("the repository pair was merged or no review was raised")
	}
}

// The merge log does not name a merged private program asset to an
// administrator who is not a member (nor match it by id); the program's
// member and the owner see it.
func TestPrivateProgram_MergeLogHidesMergedAsset_DB(t *testing.T) {
	h := newPrivProgHarness(t)
	ctx := context.Background()
	review := shared.NewID().String()
	var hiddenName string
	_ = h.db.QueryRowContext(ctx, `SELECT name FROM assets WHERE id = $1`, h.hidden).Scan(&hiddenName)
	h.exec(`INSERT INTO asset_dedup_review (id, tenant_id, normalized_name, asset_type, keep_asset_id, keep_asset_name,
			merge_asset_ids, merge_asset_names, status)
		VALUES ($1, $2, 'pp', 'domain', $3, 'pp-visible', ARRAY[$4::uuid], ARRAY[$5], 'pending')`,
		review, h.tenant, h.visible, h.hidden, hiddenName)
	dedup := postgres.NewAssetDedupRepository(h.pdb)
	// The owner decides the merge (nil scope).
	if _, err := dedup.ApproveAndMergeReport(ctx, h.tenant, review, h.owner, nil); err != nil {
		t.Fatalf("approve: %v", err)
	}
	tid, _ := shared.IDFromString(h.tenant)
	uid := func(s string) shared.ID { id, _ := shared.IDFromString(s); return id }
	read := func(scope *shared.DataScope, assetID string) string {
		rows, total, err := dedup.GetMergeLog(ctx, h.tenant, assetID, 50, scope)
		if err != nil {
			t.Fatalf("merge log: %v", err)
		}
		raw, _ := json.Marshal(rows)
		if total != len(rows) {
			t.Errorf("total %d for %d rows", total, len(rows))
		}
		return string(raw)
	}
	adminScope := &shared.DataScope{TenantID: tid, UserID: uid(h.admin), Unrestricted: true}
	if got := read(adminScope, ""); strings.Contains(got, hiddenName) || strings.Contains(got, h.hidden) || !strings.Contains(got, h.visible) {
		t.Errorf("admin, not a member: merge log = %s, want the kept asset without the merged one", got)
	}
	if got := read(adminScope, h.hidden); got != "null" && got != "[]" {
		t.Errorf("admin, not a member: the hidden id matched merge log rows: %s", got)
	}
	scopedScope := &shared.DataScope{TenantID: tid, UserID: uid(h.scoped)}
	if got := read(scopedScope, ""); strings.Contains(got, hiddenName) || strings.Contains(got, h.hidden) {
		t.Errorf("scoped member: merge log = %s, want no merged private asset", got)
	}
	memberScope := &shared.DataScope{TenantID: tid, UserID: uid(h.member), Unrestricted: true}
	if got := read(memberScope, ""); !strings.Contains(got, hiddenName) {
		t.Errorf("program member: merge log = %s, want the merged asset named", got)
	}
	if got := read(nil, h.hidden); !strings.Contains(got, hiddenName) {
		t.Errorf("owner: merge log = %s, want the merged asset named", got)
	}
}

// GET /me/assets never lists a private program asset from the caller's
// scope rows, and pages its answer.
func TestPrivateProgram_MyAssets_DB(t *testing.T) {
	h := newPrivProgHarness(t)
	svc := accesscontrol.NewGroupService(postgres.NewGroupRepository(h.pdb), logger.NewNop(),
		accesscontrol.WithAccessControlRepository(postgres.NewAccessControlRepository(h.pdb)))
	ids, more, err := svc.ListMyAssets(context.Background(), h.tenant, privProgID(t, h.scoped), pagination.New(1, 100))
	if err != nil {
		t.Fatalf("my assets: %v", err)
	}
	if len(ids) != 1 || ids[0].String() != h.visible || more {
		t.Errorf("my assets = %v (more %v), want the visible asset only", ids, more)
	}
	// One more visible row: a page of one says there is more.
	extra := shared.NewID().String()
	h.asset(extra, "pp-extra-"+extra[:8], "domain", false)
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		h.scoped, h.tenant, extra)
	ids, more, err = svc.ListMyAssets(context.Background(), h.tenant, privProgID(t, h.scoped), pagination.New(1, 1))
	if err != nil || len(ids) != 1 || !more {
		t.Errorf("page of one = %v, more %v, err %v; want one id and more", ids, more, err)
	}
	ids, more, _ = svc.ListMyAssets(context.Background(), h.tenant, privProgID(t, h.scoped), pagination.New(2, 1))
	if len(ids) != 1 || more || ids[0].String() == h.hidden {
		t.Errorf("second page = %v, more %v; want the other visible asset and no more", ids, more)
	}
}

func privProgID(t *testing.T, s string) shared.ID {
	t.Helper()
	id, err := shared.IDFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
