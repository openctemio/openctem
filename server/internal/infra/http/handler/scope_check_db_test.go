package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/app/scopeauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type fakeDryRun struct {
	results []scansvc.DryRunResult
	routing scansvc.DryRunRouting
}

func (f fakeDryRun) DryRun(context.Context, scansvc.DryRunInput) (*scansvc.DryRunOutcome, error) {
	return &scansvc.DryRunOutcome{Results: f.results, Routing: f.routing}, nil
}

type fakeCoverage struct{}

func (fakeCoverage) CoverOf(_ context.Context, _ shared.ID, targets []string) (map[string]scopeauth.Via, error) {
	out := map[string]scopeauth.Via{}
	for _, t := range targets {
		if strings.HasSuffix(t, "ok.example") {
			out[t] = scopeauth.Via{Kind: scopeauth.KindScopeTarget, ID: "t1", Pattern: "*.ok.example", Proof: scopeauth.ProofAsserted}
		}
	}
	return out, nil
}

// POST /scope/check names the caller's own entry behind a refusal and keeps
// only the fixes the caller may take (RFC-054 §6.4).
func TestScopeCheck_DryRunResponse_DB(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, db)
	other := seedHandlerTenant(ctx, t, db)
	mustExec(ctx, t, db, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, approvals_required) VALUES ($1,'domain','pend.example','pending',1)`, tenantID)
	// Another tenant's pending entry for the same name explains nothing here.
	mustExec(ctx, t, db, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, approvals_required) VALUES ($1,'domain','*.b.example','pending',1)`, other)

	pg := &postgres.DB{DB: db}
	svc := scopeapp.NewService(postgres.NewScopeTargetRepository(pg), postgres.NewScopeExclusionRepository(pg), postgres.NewAssetRepository(pg), logger.NewNop())
	h := NewScopeHandler(svc, validator.New(), logger.NewNop())
	h.SetDryRun(fakeDryRun{results: []scansvc.DryRunResult{
		{Target: "app.ok.example", Allowed: true},
		{Target: "pend.example", Code: scopedom.RefusalNoEntry},
		{Target: "x.b.example", Code: scopedom.RefusalNoEntry},
		{Target: "portal.gov.vn", Code: scopedom.RefusalDenyList},
	}}, fakeCoverage{})

	call := func(admin bool, perms []string) CheckScopeResponse {
		t.Helper()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check", strings.NewReader(`{"targets":["app.ok.example","pend.example","x.b.example","portal.gov.vn"]}`))
		c := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID)
		c = context.WithValue(c, middleware.IsAdminKey, admin)
		c = context.WithValue(c, middleware.FetchedPermissionsKey, perms)
		rec := httptest.NewRecorder()
		h.CheckScope(rec, req.WithContext(c))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var out CheckScopeResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	by := func(out CheckScopeResponse) map[string]ScopeCheckResult {
		m := map[string]ScopeCheckResult{}
		for _, r := range out.Results {
			m[r.Target] = r
		}
		return m
	}

	adm := by(call(true, nil))
	if r := adm["app.ok.example"]; !r.Allowed || r.Via == nil || r.Via.Pattern != "*.ok.example" {
		t.Errorf("allowed: %+v", r)
	}
	if r := adm["pend.example"]; r.Code != scopedom.RefusalEntryPending || r.Rule == nil || r.Rule.Pattern != "pend.example" {
		t.Errorf("pending entry: %+v", r)
	}
	if r := adm["x.b.example"]; r.Code != scopedom.RefusalNoEntry || r.Rule != nil {
		t.Errorf("another tenant's entry leaked into the explanation: %+v", r)
	}
	if r := adm["portal.gov.vn"]; r.Code != scopedom.RefusalDenyList || r.Rule == nil || r.Rule.Kind != scopedom.RulePlatformPolicy || r.Rule.Pattern != "" {
		t.Errorf("deny list: %+v", r)
	}
	hasAction := func(r ScopeCheckResult, a string) bool {
		for _, f := range r.Fixes {
			if f.Action == a {
				return true
			}
		}
		return false
	}
	if !hasAction(adm["x.b.example"], scopedom.FixAllowTemporarily) || hasAction(adm["x.b.example"], scopedom.FixRequestAccess) {
		t.Errorf("admin fixes: %+v", adm["x.b.example"].Fixes)
	}
	mem := by(call(false, []string{"attack_surface:scope:read", "attack_surface:scope:write"}))
	if hasAction(mem["x.b.example"], scopedom.FixAllowTemporarily) || !hasAction(mem["x.b.example"], scopedom.FixRequestAccess) {
		t.Errorf("member fixes: %+v", mem["x.b.example"].Fixes)
	}
	if hasAction(mem["pend.example"], scopedom.FixApproveEntry) {
		t.Errorf("a member was offered to approve: %+v", mem["pend.example"].Fixes)
	}
}

// tier_exceeds names the caller's entry with the highest ceiling and offers
// raising it to approvers only; another tenant's higher entry is never named
// (RFC-054 §6.5).
func TestScopeCheck_TierExceeds_DB(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, db)
	other := seedHandlerTenant(ctx, t, db)
	mustExec(ctx, t, db, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, max_tier) VALUES ($1,'domain','*.low.example','active',0)`, tenantID)
	mustExec(ctx, t, db, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, max_tier, expires_at, reason, approvals_required)
		VALUES ($1,'domain','*.low.example','active',2, now() + interval '3 days', 'pentest', 1)`, other)

	pg := &postgres.DB{DB: db}
	svc := scopeapp.NewService(postgres.NewScopeTargetRepository(pg), postgres.NewScopeExclusionRepository(pg), postgres.NewAssetRepository(pg), logger.NewNop())
	h := NewScopeHandler(svc, validator.New(), logger.NewNop())
	h.SetDryRun(fakeDryRun{results: []scansvc.DryRunResult{{Target: "app.low.example", Code: scopedom.RefusalTierExceeds}}}, fakeCoverage{})

	call := func(admin bool, perms []string) ScopeCheckResult {
		t.Helper()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check", strings.NewReader(`{"targets":["app.low.example"],"tier":1}`))
		c := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID)
		c = context.WithValue(c, middleware.IsAdminKey, admin)
		c = context.WithValue(c, middleware.FetchedPermissionsKey, perms)
		rec := httptest.NewRecorder()
		h.CheckScope(rec, req.WithContext(c))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var out CheckScopeResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Results[0]
	}
	adm := call(true, nil)
	if adm.Code != scopedom.RefusalTierExceeds || adm.Rule == nil || adm.Rule.Pattern != "*.low.example" {
		t.Fatalf("admin: %+v", adm)
	}
	var mine string
	if err := db.QueryRowContext(ctx, `SELECT id FROM scope_targets WHERE tenant_id = $1`, tenantID).Scan(&mine); err != nil {
		t.Fatal(err)
	}
	if adm.Rule.ID != mine {
		t.Fatalf("the rule names %s, not the caller's entry %s", adm.Rule.ID, mine)
	}
	if len(adm.Fixes) != 1 || adm.Fixes[0].Action != scopedom.FixRaiseTier || adm.Fixes[0].ID != mine || adm.Fixes[0].Tier != "t1" {
		t.Fatalf("admin fixes: %+v", adm.Fixes)
	}
	mem := call(false, []string{"attack_surface:scope:read", "attack_surface:scope:write"})
	if mem.Code != scopedom.RefusalTierExceeds || len(mem.Fixes) != 0 {
		t.Fatalf("member: %+v (raising a tier is for approvers)", mem)
	}
}

type recordingDryRun struct {
	got     []scansvc.DryRunInput
	results []scansvc.DryRunResult
}

func (f *recordingDryRun) DryRun(_ context.Context, in scansvc.DryRunInput) (*scansvc.DryRunOutcome, error) {
	f.got = append(f.got, in)
	return &scansvc.DryRunOutcome{Results: f.results}, nil
}

// asset_ids reach the dry run as ids; an asset the caller may not see comes
// back by its id only, with no fixes, and the request is bounded
// (RFC-054 §6.4).
func TestScopeCheck_AssetIDs_DB(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, db)
	pg := &postgres.DB{DB: db}
	svc := scopeapp.NewService(postgres.NewScopeTargetRepository(pg), postgres.NewScopeExclusionRepository(pg), postgres.NewAssetRepository(pg), logger.NewNop())
	h := NewScopeHandler(svc, validator.New(), logger.NewNop())
	mine, hidden := shared.NewID().String(), shared.NewID().String()
	dry := &recordingDryRun{results: []scansvc.DryRunResult{
		{Target: "app.ok.example", AssetID: mine, Allowed: true},
		{Target: hidden, AssetID: hidden, Code: scopedom.RefusalOutOfDataScope, Reason: "outside"},
	}}
	h.SetDryRun(dry, fakeCoverage{})

	call := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check", strings.NewReader(body))
		c := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID)
		c = context.WithValue(c, middleware.IsAdminKey, true)
		rec := httptest.NewRecorder()
		h.CheckScope(rec, req.WithContext(c))
		return rec
	}

	rec := call(`{"asset_ids":["` + mine + `","` + hidden + `"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if len(dry.got) != 1 || len(dry.got[0].AssetIDs) != 2 || len(dry.got[0].Targets) != 0 || dry.got[0].Tier != 1 {
		t.Fatalf("dry-run input = %+v", dry.got)
	}
	var out CheckScopeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if r := out.Results[0]; !r.Allowed || r.AssetID != mine || r.Via == nil {
		t.Fatalf("own asset = %+v", r)
	}
	if r := out.Results[1]; r.Allowed || r.Target != hidden || r.AssetID != hidden || r.Code != scopedom.RefusalOutOfDataScope || len(r.Fixes) != 0 || r.Rule != nil {
		t.Fatalf("hidden asset = %+v", r)
	}

	many := make([]string, 0, 201)
	for range 201 {
		many = append(many, `"`+shared.NewID().String()+`"`)
	}
	for name, body := range map[string]string{
		"empty":             `{}`,
		"not a uuid":        `{"asset_ids":["nope"]}`,
		"too many assets":   `{"asset_ids":[` + strings.Join(many, ",") + `]}`,
		"too many together": `{"targets":["a.example"],"asset_ids":[` + strings.Join(many[:200], ",") + `]}`,
	} {
		// 400 for the size rule, 422 for a field validation error.
		if rec := call(body); rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d, want 400 or 422", name, rec.Code)
		}
	}
	if len(dry.got) != 1 {
		t.Fatalf("a refused request reached the dry run: %d calls", len(dry.got))
	}
}

type hiddenProgramsOf []shared.ID

func (p hiddenProgramsOf) HiddenProgramIDs(context.Context, shared.ID, shared.ID) ([]shared.ID, error) {
	return p, nil
}

func (p hiddenProgramsOf) UnknownProgramIDs(context.Context, shared.ID, shared.ID) ([]shared.ID, error) {
	return nil, nil
}

type coveredBy struct{ via scopeauth.Via }

func (c coveredBy) CoverOf(_ context.Context, _ shared.ID, targets []string) (map[string]scopeauth.Via, error) {
	out := map[string]scopeauth.Via{}
	for _, t := range targets {
		out[t] = c.via
	}
	return out, nil
}

// The check names no entry of a private program the caller is not in, neither
// the one that allows a target nor the one a refusal is about.
func TestScopeCheck_HiddenProgramEntries_DB(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, db)
	var program, active, pending string
	for _, q := range []struct {
		to   *string
		sql  string
		args []any
	}{
		{&program, `INSERT INTO bounty_programs (tenant_id, name, program_url, terms_sha256)
			VALUES ($1, 'Private', 'https://program.example.com', repeat('0', 64)) RETURNING id`, []any{tenantID}},
		{&active, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin, authorization_source, program_id)
			VALUES ($1, 'domain', '*.active-secret.example', 'active', 'manual', 'program', $2) RETURNING id`, []any{tenantID, &program}},
		{&pending, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin, authorization_source, program_id)
			VALUES ($1, 'domain', '*.team.pending-secret.example', 'pending', 'manual', 'program', $2) RETURNING id`, []any{tenantID, &program}},
	} {
		if err := db.QueryRowContext(ctx, q.sql, q.args...).Scan(q.to); err != nil {
			t.Fatal(err)
		}
	}
	pid, err := shared.IDFromString(program)
	if err != nil {
		t.Fatal(err)
	}
	pg := &postgres.DB{DB: db}
	svc := scopeapp.NewService(postgres.NewScopeTargetRepository(pg), postgres.NewScopeExclusionRepository(pg), postgres.NewAssetRepository(pg), logger.NewNop())
	h := NewScopeHandler(svc, validator.New(), logger.NewNop())
	h.SetDryRun(&recordingDryRun{results: []scansvc.DryRunResult{
		{Target: "a.active-secret.example", Allowed: true},
		{Target: "a.team.pending-secret.example", Code: scopedom.RefusalNoEntry},
	}}, coveredBy{scopeauth.Via{Kind: scopeauth.KindScopeTarget, ID: active, Pattern: "*.active-secret.example", Proof: scopeauth.ProofAsserted}})

	check := func() string {
		t.Helper()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check",
			strings.NewReader(`{"targets":["a.active-secret.example","a.team.pending-secret.example"]}`))
		c := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID)
		c = context.WithValue(c, middleware.IsAdminKey, true)
		rec := httptest.NewRecorder()
		h.CheckScope(rec, req.WithContext(c))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	for _, s := range []string{active, pending, "*.active-secret.example", "*.team.pending-secret.example"} {
		if body := check(); !strings.Contains(body, s) {
			t.Errorf("a member of the program reads %q: %s", s, body)
		}
	}
	h.SetHiddenPrograms(hiddenProgramsOf{pid})
	body := check()
	for _, s := range []string{active, pending, "*.active-secret.example", "*.team.pending-secret.example", scopedom.RefusalEntryPending} {
		if strings.Contains(body, s) {
			t.Errorf("the check names %q: %s", s, body)
		}
	}
	if !strings.Contains(body, `"allowed":true`) {
		t.Errorf("a covered target stays allowed: %s", body)
	}
}

// authorityDryRun answers from the stored scope, as the dispatch gate does.
type authorityDryRun struct{ targets scopeauth.Targets }

type noVerifiedNames struct{}

func (noVerifiedNames) VerifiedDomainNames(context.Context, shared.ID) ([]string, error) {
	return nil, nil
}

func (f authorityDryRun) DryRun(ctx context.Context, in scansvc.DryRunInput) (*scansvc.DryRunOutcome, error) {
	auth, err := scopeauth.Load(ctx, in.TenantID, f.targets, noVerifiedNames{})
	if err != nil {
		return nil, err
	}
	out := &scansvc.DryRunOutcome{}
	for _, t := range in.Targets {
		r := scansvc.DryRunResult{Target: t}
		if _, r.Allowed = auth.CoversAt(t, scopedom.Tier(in.Tier)); !r.Allowed {
			r.Code = scopedom.RefusalNoEntry
			if _, ok := auth.Covers(t); ok {
				r.Code = scopedom.RefusalTierExceeds
			}
		}
		out.Results = append(out.Results, r)
	}
	return out, nil
}

func (f authorityDryRun) CoverOf(ctx context.Context, tenantID shared.ID, targets []string) (map[string]scopeauth.Via, error) {
	auth, err := scopeauth.Load(ctx, tenantID, f.targets, noVerifiedNames{})
	if err != nil {
		return nil, err
	}
	out := map[string]scopeauth.Via{}
	for _, t := range targets {
		if v, ok := auth.Covers(t); ok {
			out[t] = v
		}
	}
	return out, nil
}

// unknownPrograms: the caller belongs to none of these private programs.
type unknownPrograms struct{ hidden, unknown []shared.ID }

func (p unknownPrograms) HiddenProgramIDs(context.Context, shared.ID, shared.ID) ([]shared.ID, error) {
	return p.hidden, nil
}

func (p unknownPrograms) UnknownProgramIDs(context.Context, shared.ID, shared.ID) ([]shared.ID, error) {
	return p.unknown, nil
}

// A target only a private program covers is answered to people outside it like
// a target nothing covers, at every tier. A member who has not accepted the
// program's terms knows the program: their answer stays, without the entry.
func TestScopeCheck_PrivateProgramIsNotToldOf_DB(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, db)
	var program string
	if err := db.QueryRowContext(ctx, `INSERT INTO bounty_programs (tenant_id, name, program_url, terms_sha256)
		VALUES ($1, 'Private', 'https://program.example.com', repeat('0', 64)) RETURNING id`, tenantID).Scan(&program); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin, authorization_source, program_id, max_tier)
		VALUES ($1, 'domain', '*.secret.example', 'active', 'manual', 'program', $2, 1)`, tenantID, program); err != nil {
		t.Fatal(err)
	}
	pg := &postgres.DB{DB: db}
	programs := postgres.NewBountyProgramRepository(pg)
	svc := scopeapp.NewService(postgres.NewScopeTargetRepository(pg), postgres.NewScopeExclusionRepository(pg), postgres.NewAssetRepository(pg), logger.NewNop())
	svc.SetProgramExclusions(programs)
	h := NewScopeHandler(svc, validator.New(), logger.NewNop())
	h.SetDryRun(authorityDryRun{svc}, authorityDryRun{svc})
	check := func(target string, tier int) string {
		t.Helper()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check",
			strings.NewReader(fmt.Sprintf(`{"targets":[%q],"tier":%d}`, target, tier)))
		c := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID)
		c = context.WithValue(c, middleware.IsAdminKey, true)
		rec := httptest.NewRecorder()
		h.CheckScope(rec, req.WithContext(c))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		// The offered fixes name the caller's own target and its domain.
		_, domain, _ := strings.Cut(target, ".")
		return strings.ReplaceAll(strings.ReplaceAll(rec.Body.String(), target, "TARGET"), domain, "DOMAIN")
	}
	pid := shared.MustIDFromString(program)
	h.SetHiddenPrograms(unknownPrograms{hidden: []shared.ID{pid}, unknown: []shared.ID{pid}})
	for tier := 0; tier <= 2; tier++ {
		if got, want := check("a.secret.example", tier), check("a.nobody.example", tier); got != want {
			t.Errorf("tier %d: a non-member can tell the target apart:\n%s%s", tier, got, want)
		}
	}
	h.SetHiddenPrograms(unknownPrograms{hidden: []shared.ID{pid}})
	if got := check("a.secret.example", 1); !strings.Contains(got, `"allowed":true`) || strings.Contains(got, "DOMAIN") {
		t.Errorf("a member before the terms: %s", got)
	}
}

// The preview of a single-scanner scan checks at the scanner's own tier (the
// one its create refuses tier_exceeds at), unless the caller names a tier; an
// unknown scanner is safe active, like the create path.
func TestScopeCheck_ScannerNameSetsTier_DB(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, db)
	pg := &postgres.DB{DB: db}
	svc := scopeapp.NewService(postgres.NewScopeTargetRepository(pg), postgres.NewScopeExclusionRepository(pg), postgres.NewAssetRepository(pg), logger.NewNop())
	h := NewScopeHandler(svc, validator.New(), logger.NewNop())
	rec := &recordingDryRun{results: []scansvc.DryRunResult{{Target: "app.example.com", Code: scopedom.RefusalNoEntry}}}
	h.SetDryRun(rec, fakeCoverage{})

	tierFor := func(body string) int {
		t.Helper()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check", strings.NewReader(body))
		c := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID)
		c = context.WithValue(c, middleware.IsAdminKey, true)
		w := httptest.NewRecorder()
		h.CheckScope(w, req.WithContext(c))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", body, w.Code, w.Body.String())
		}
		var out CheckScopeResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: decode: %v", body, err)
		}
		got := rec.got[len(rec.got)-1].Tier
		if out.Tier != got {
			t.Fatalf("%s: response tier %d, checked at %d", body, out.Tier, got)
		}
		return got
	}
	want := int(scansvc.ProbeTier("zap"))
	if want != 2 {
		t.Fatalf("catalog: zap probes at %d, this test expects the intrusive tier", want)
	}
	if got := tierFor(`{"targets":["app.example.com"],"scanner_name":"zap"}`); got != want {
		t.Fatalf("scanner_name zap: tier %d, want %d", got, want)
	}
	if got := tierFor(`{"targets":["app.example.com"],"scanner_name":"zap","tier":0}`); got != 0 {
		t.Fatalf("an explicit tier must win: got %d", got)
	}
	if got := tierFor(`{"targets":["app.example.com"],"scanner_name":"no-such-tool"}`); got != 1 {
		t.Fatalf("unknown scanner: tier %d, want 1", got)
	}
	if got := tierFor(`{"targets":["app.example.com"]}`); got != 1 {
		t.Fatalf("default: tier %d, want 1", got)
	}
}

// The scope check says where the scan would run (the organization's own
// sensor by name, never a platform sensor), never shows what a refused
// hostname resolved to (the answer may come from the platform's own
// network), and offers "use your own sensor" for proof
// at every tier (proof applies only to platform sensors).
func TestScopeCheck_RoutingResolvedAndProofFixes_DB(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, db)
	pg := &postgres.DB{DB: db}
	svc := scopeapp.NewService(postgres.NewScopeTargetRepository(pg), postgres.NewScopeExclusionRepository(pg), postgres.NewAssetRepository(pg), logger.NewNop())
	h := NewScopeHandler(svc, validator.New(), logger.NewNop())
	h.SetDryRun(fakeDryRun{
		results: []scansvc.DryRunResult{
			{Target: "intra.acme.example", Code: scopedom.RefusalZoneNone},
			{Target: "www.acme.example", Code: scopedom.RefusalProofRequired},
		},
		routing: scansvc.DryRunRouting{Preference: "auto", RunsOn: scansvc.RoutingTenant, Reason: scansvc.RoutingReasonProof,
			SensorID: "0192a7c4-0000-7000-8000-000000000001", SensorName: "sensor-docker-01"},
	}, fakeCoverage{})
	call := func(tier int) CheckScopeResponse {
		t.Helper()
		body := `{"targets":["intra.acme.example","www.acme.example"],"tier":` + strconv.Itoa(tier) + `}`
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check", strings.NewReader(body))
		c := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID)
		c = context.WithValue(c, middleware.IsAdminKey, true)
		rec := httptest.NewRecorder()
		h.CheckScope(rec, req.WithContext(c))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var out CheckScopeResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := call(1)
	if out.Routing.RunsOn != "tenant" || out.Routing.Reason != "platform_needs_proof" || out.Routing.Sensor == nil || out.Routing.Sensor.Name != "sensor-docker-01" {
		t.Fatalf("routing: %+v", out.Routing)
	}
	if len(out.Results[0].Resolved) != 0 {
		t.Fatalf("resolved: %+v", out.Results[0])
	}
	hasFix := func(r ScopeCheckResult, action string) bool {
		for _, f := range r.Fixes {
			if f.Action == action {
				return true
			}
		}
		return false
	}
	if !hasFix(out.Results[1], scopedom.FixUseTenantSensor) || !hasFix(out.Results[1], scopedom.FixVerifyDomain) {
		t.Fatalf("safe-active proof fixes: %+v", out.Results[1].Fixes)
	}
	intrusive := call(2)
	// Proof is for platform sensors only, at any tier: the own sensor helps an
	// intrusive probe too.
	if !hasFix(intrusive.Results[1], scopedom.FixUseTenantSensor) || !hasFix(intrusive.Results[1], scopedom.FixVerifyDomain) {
		t.Fatalf("intrusive proof fixes: %+v", intrusive.Results[1].Fixes)
	}
}

// tierDryRun refuses tier_exceeds above maxTier and records the tenant of
// every call (the remedies' re-check runs for the caller's tenant only).
type tierDryRun struct {
	maxTier int
	routing scansvc.DryRunRouting
	tenants *[]string
	tiers   *[]int
}

func (f tierDryRun) DryRun(_ context.Context, in scansvc.DryRunInput) (*scansvc.DryRunOutcome, error) {
	*f.tenants = append(*f.tenants, in.TenantID.String())
	*f.tiers = append(*f.tiers, in.Tier)
	out := &scansvc.DryRunOutcome{Routing: f.routing}
	for _, t := range in.Targets {
		switch {
		case strings.HasPrefix(t, "proof."):
			out.Results = append(out.Results, scansvc.DryRunResult{Target: t, Code: scopedom.RefusalProofRequired})
		case in.Tier > f.maxTier:
			out.Results = append(out.Results, scansvc.DryRunResult{Target: t, Code: scopedom.RefusalTierExceeds})
		default:
			out.Results = append(out.Results, scansvc.DryRunResult{Target: t, Allowed: true})
		}
	}
	return out, nil
}

// POST /scope/check ranks the remedies of each refusal: run on the
// organization's own sensor (only when one is online), verify the domain
// (only for a caller who may), a lower intensity (only when the same gate
// lets the target through at that tier, and only for an explicit tier), and
// remove last.
func TestScopeCheck_Remedies_DB(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, db)
	pg := &postgres.DB{DB: db}
	svc := scopeapp.NewService(postgres.NewScopeTargetRepository(pg), postgres.NewScopeExclusionRepository(pg), postgres.NewAssetRepository(pg), logger.NewNop())

	type call struct {
		body   string
		admin  bool
		perms  []string
		sensor bool
	}
	run := func(c call) (map[string][]scopedom.Remedy, []string, []int) {
		t.Helper()
		var tenants []string
		var tiers []int
		h := NewScopeHandler(svc, validator.New(), logger.NewNop())
		h.SetDryRun(tierDryRun{maxTier: 1, tenants: &tenants, tiers: &tiers,
			routing: scansvc.DryRunRouting{Preference: "platform", RunsOn: scansvc.RoutingPlatform, TenantSensor: c.sensor}}, fakeCoverage{})
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check", strings.NewReader(c.body))
		cx := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID)
		cx = context.WithValue(cx, middleware.IsAdminKey, c.admin)
		cx = context.WithValue(cx, middleware.FetchedPermissionsKey, c.perms)
		rec := httptest.NewRecorder()
		h.CheckScope(rec, req.WithContext(cx))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var out CheckScopeResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		m := map[string][]scopedom.Remedy{}
		for _, r := range out.Results {
			if r.Allowed && len(r.Remedies) > 0 {
				t.Errorf("an allowed target got remedies: %+v", r)
			}
			m[r.Target] = r.Remedies
		}
		return m, tenants, tiers
	}
	acts := func(rs []scopedom.Remedy) string {
		out := make([]string, 0, len(rs))
		for _, r := range rs {
			out = append(out, r.Action)
		}
		return strings.Join(out, ",")
	}
	body := `{"targets":["proof.acme.example","app.acme.example"],"sensor_preference":"platform","tier":2}`

	// Admin, own sensor online: run on it first, then verify, remove.
	got, tenants, tiers := run(call{body: body, admin: true, sensor: true})
	if a := acts(got["proof.acme.example"]); a != "run_on_tenant_sensor,verify_domain,remove" {
		t.Errorf("proof remedies (admin, sensor): %s", a)
	}
	if r := got["proof.acme.example"]; len(r) < 2 || r[1].Domain != "acme.example" {
		t.Errorf("verify names the registrable domain: %+v", r)
	}
	// Intrusive refused, safe active allowed: lower to tier 1.
	if a := acts(got["app.acme.example"]); a != "lower_intensity,remove" {
		t.Errorf("tier remedies: %s", a)
	}
	if r := got["app.acme.example"]; r[0].Tier == nil || *r[0].Tier != 1 {
		t.Errorf("lower intensity tier: %+v", r)
	}
	if len(tiers) != 2 || tiers[1] != 1 {
		t.Errorf("the re-check runs once at the next tier down: %v", tiers)
	}
	for _, tn := range tenants {
		if tn != tenantID {
			t.Errorf("a dry run ran for another tenant: %s", tn)
		}
	}

	// No own sensor: verify first; a member without approve gets remove only.
	got, _, _ = run(call{body: body, admin: true})
	if a := acts(got["proof.acme.example"]); a != "verify_domain,remove" {
		t.Errorf("proof remedies (admin, no sensor): %s", a)
	}
	got, _, _ = run(call{body: body, perms: []string{"attack_surface:scope:read"}})
	if a := acts(got["proof.acme.example"]); a != "remove" {
		t.Errorf("proof remedies (member without approve): %s", a)
	}

	// A single scanner's tier (no explicit tier) is never lowered.
	got, _, tiers = run(call{body: `{"targets":["app.acme.example"],"scanner_name":"zap"}`, admin: true})
	if a := acts(got["app.acme.example"]); a != "remove" {
		t.Errorf("scanner tier remedies: %s", a)
	}
	if len(tiers) != 1 {
		t.Errorf("no re-check without an explicit tier: %v", tiers)
	}
}

// A member who may read scope but not start scans gets the scope decision
// alone: the dry run skips zone routing for them, so no name is resolved on
// their behalf and no answer says whether a name resolves. A scan permission
// (or an administrator) gets the routed answer. Fail closed: no permission
// set at all reads as scope only.
func TestScopeCheck_ScopeOnlyWithoutScanPermission_DB(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, db)
	pg := &postgres.DB{DB: db}
	svc := scopeapp.NewService(postgres.NewScopeTargetRepository(pg), postgres.NewScopeExclusionRepository(pg), postgres.NewAssetRepository(pg), logger.NewNop())
	h := NewScopeHandler(svc, validator.New(), logger.NewNop())
	rec := &recordingDryRun{results: []scansvc.DryRunResult{{Target: "app.example.com", Code: scopedom.RefusalTierExceeds}}}
	h.SetDryRun(rec, fakeCoverage{})

	scopeOnlyFor := func(name string, set func(context.Context) context.Context) []bool {
		t.Helper()
		rec.got = nil
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check",
			strings.NewReader(`{"targets":["app.example.com"],"tier":2}`))
		c := set(context.WithValue(req.Context(), middleware.TenantIDKey, tenantID))
		w := httptest.NewRecorder()
		h.CheckScope(w, req.WithContext(c))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", name, w.Code, w.Body.String())
		}
		var got []bool
		for _, in := range rec.got {
			got = append(got, in.ScopeOnly)
		}
		if len(got) == 0 {
			t.Fatalf("%s: the dry run was not called", name)
		}
		return got
	}
	perms := func(p ...string) func(context.Context) context.Context {
		return func(c context.Context) context.Context {
			return context.WithValue(c, middleware.FetchedPermissionsKey, p)
		}
	}
	for name, set := range map[string]func(context.Context) context.Context{
		"viewer":         perms("scope:read"),
		"no permissions": func(c context.Context) context.Context { return c },
	} {
		// Every dry run of the request (the lower-tier retries too) is scope only.
		for i, only := range scopeOnlyFor(name, set) {
			if !only {
				t.Errorf("%s: dry run %d routed over zones; want scope only", name, i)
			}
		}
	}
	for name, set := range map[string]func(context.Context) context.Context{
		"scan writer":   perms("scope:read", "scans:write"),
		"scan executor": perms("scope:read", "scans:execute"),
		"administrator": func(c context.Context) context.Context { return context.WithValue(c, middleware.IsAdminKey, true) },
	} {
		for i, only := range scopeOnlyFor(name, set) {
			if only {
				t.Errorf("%s: dry run %d was scope only; want the routed answer", name, i)
			}
		}
	}
}

// An allowed target no entry covers is said to be what it is: a private
// target goes through its scan zone, a public one is Not decided.
func TestScopeCheck_UncoveredAllowedKind_DB(t *testing.T) {
	db, ctx := openScopingTestDB(t)
	tenantID := seedHandlerTenant(ctx, t, db)
	pg := &postgres.DB{DB: db}
	svc := scopeapp.NewService(postgres.NewScopeTargetRepository(pg), postgres.NewScopeExclusionRepository(pg), postgres.NewAssetRepository(pg), logger.NewNop())
	h := NewScopeHandler(svc, validator.New(), logger.NewNop())
	h.SetDryRun(fakeDryRun{results: []scansvc.DryRunResult{
		{Target: "10.20.30.40", Allowed: true},
		{Target: "build.corp.internal", Allowed: true},
		{Target: "stray.example", Allowed: true},
		{Target: "arn:aws:s3:::bucket", Allowed: true},
	}}, fakeCoverage{})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/scope/check",
		strings.NewReader(`{"targets":["10.20.30.40","build.corp.internal","stray.example","arn:aws:s3:::bucket"]}`))
	c := context.WithValue(req.Context(), middleware.TenantIDKey, tenantID)
	c = context.WithValue(c, middleware.IsAdminKey, true)
	rec := httptest.NewRecorder()
	h.CheckScope(rec, req.WithContext(c))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var out CheckScopeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"10.20.30.40": "internal", "build.corp.internal": "internal", "stray.example": "undecided", "arn:aws:s3:::bucket": ""}
	for _, r := range out.Results {
		kind := ""
		if r.Via != nil {
			kind = r.Via.Kind
		}
		if !r.Allowed || kind != want[r.Target] {
			t.Errorf("%s: allowed %v, kind %q, want %q", r.Target, r.Allowed, kind, want[r.Target])
		}
	}
}
