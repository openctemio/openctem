package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// Changing several scope entries at once: tenant-scoped, the same rules as
// one change per entry, per-entry results, one audit entry per changed entry
// with the batch id, and a read-only impact preview over the caller's
// visible assets.
func TestScopeBulkTargetActions_DB(t *testing.T) {
	h := newChangeAuditHarness(t, func(s *scopeapp.Service, _ *handler.ScopeHandler, db *postgres.DB) {
		cov := postgres.NewScopeCoverageRepository(db)
		s.SetCoverage(cov, unrestrictedScope{})
		s.SetEntryImpact(cov)
	})
	org, other := h.tenant(), h.tenant()
	owner := h.member(org, "owner")
	member := h.member(org, "member")
	reader := h.member(org, "viewer")
	h.customRoleMember(reader, org, permission.ScopeRead)
	h.mintToken(&reader, org)
	otherOwner := h.member(other, "owner")
	ctx := context.Background()

	entry := func(tenantID, typ, pattern, status string) string {
		t.Helper()
		var id string
		if err := h.db.QueryRowContext(ctx, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin)
			VALUES ($1, $2, $3, $4, 'manual') RETURNING id`, tenantID, typ, pattern, status).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	asset := func(tenantID, name, typ string) {
		t.Helper()
		h.exec(`INSERT INTO assets (tenant_id, name, asset_type, status) VALUES ($1, $2, $3, 'active')`, tenantID, name, typ)
	}
	e1 := entry(org, "domain", "*.bulk-one.example", "active")
	e2 := entry(org, "domain", "b.bulk-two.example", "active")
	e3 := entry(org, "cidr", "198.51.100.0/24", "active")
	// Another entry still covers b.bulk-keep.example: deactivating e4
	// removes nothing.
	e4 := entry(org, "domain", "b.bulk-keep.example", "active")
	entry(org, "domain", "*.bulk-keep.example", "active")
	theirs := entry(other, "domain", "*.bulk-one.example", "active")
	asset(org, "x.bulk-one.example", "subdomain")
	asset(org, "198.51.100.7", "ip_address")
	asset(org, "b.bulk-keep.example", "subdomain")
	asset(other, "y.bulk-one.example", "subdomain")

	preview := func(u policyUser, body string) handler.BulkScopeTargetPreviewResponse {
		t.Helper()
		var out handler.BulkScopeTargetPreviewResponse
		if err := json.Unmarshal([]byte(h.expect(u, http.MethodPost, "/api/v1/scope/targets/bulk/preview", body, http.StatusOK)), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	ids := func(v ...string) string {
		raw, _ := json.Marshal(v)
		return string(raw)
	}
	if p := preview(reader, `{"action":"deactivate","target_ids":`+ids(e1, e2, e3, e4)+`}`); p.AssetsLeaving != 2 {
		t.Fatalf("leaving = %+v, want 2 (the asset another entry covers stays)", p)
	}
	// Another organization's ids count for nothing, both ways.
	if p := preview(otherOwner, `{"action":"deactivate","target_ids":`+ids(e1, e3)+`}`); p.AssetsLeaving != 0 {
		t.Fatalf("another tenant's preview counted our entries: %+v", p)
	}
	if p := preview(owner, `{"action":"deactivate","target_ids":`+ids(theirs)+`}`); p.AssetsLeaving != 0 {
		t.Fatalf("our preview counted another tenant's entry: %+v", p)
	}

	act := func(u policyUser, body string, want int) handler.BulkScopeTargetActionResponse {
		t.Helper()
		var out handler.BulkScopeTargetActionResponse
		raw := h.expect(u, http.MethodPost, "/api/v1/scope/targets/bulk/actions", body, want)
		if want == http.StatusOK {
			if err := json.Unmarshal([]byte(raw), &out); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	// scope:read alone changes nothing.
	act(reader, `{"action":"deactivate","target_ids":`+ids(e1)+`}`, http.StatusForbidden)
	// Bounds.
	act(owner, `{"action":"set_max_tier","target_ids":`+ids(e1)+`}`, http.StatusBadRequest)
	act(owner, `{"action":"delete","target_ids":`+ids(e1)+`}`, http.StatusUnprocessableEntity)

	res := act(owner, `{"action":"deactivate","target_ids":`+ids(e1, theirs, e1)+`}`, http.StatusOK)
	if res.Affected != 1 || res.Failed != 1 || len(res.Results) != 2 || !res.Results[0].OK ||
		res.Results[1].OK || res.Results[1].Code != "NOT_FOUND" || res.BatchID == "" {
		t.Fatalf("deactivate = %+v", res)
	}
	status := func(id string) string {
		t.Helper()
		var s string
		if err := h.db.QueryRowContext(ctx, `SELECT status FROM scope_targets WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if status(e1) != "inactive" || status(theirs) != "active" {
		t.Fatalf("status e1=%s theirs=%s", status(e1), status(theirs))
	}
	var batch string
	if err := h.db.QueryRowContext(ctx, `SELECT COALESCE(metadata->>'batch_id', '') FROM audit_logs
		WHERE tenant_id = $1 AND action = 'scope_target.deactivated' AND resource_id = $2`, org, e1).Scan(&batch); err != nil || batch != res.BatchID {
		t.Fatalf("audit batch id = %q (%v), want %q", batch, err, res.BatchID)
	}
	if rows := h.auditRows(other, "scope_target."); len(rows) != 0 {
		t.Fatalf("another tenant got audit rows: %d", len(rows))
	}

	// Putting it back into effect: the preview counts what enters.
	if p := preview(owner, `{"action":"activate","target_ids":`+ids(e1)+`}`); p.AssetsEntering != 1 {
		t.Fatalf("entering = %+v", p)
	}
	// A member may not widen: the row says so, nothing changes.
	res = act(member, `{"action":"activate","target_ids":`+ids(e1)+`}`, http.StatusOK)
	if res.Affected != 0 || res.Failed != 1 || res.Results[0].Code == "" || status(e1) != "inactive" {
		t.Fatalf("member activate = %+v (status %s)", res, status(e1))
	}
	if res = act(owner, `{"action":"activate","target_ids":`+ids(e1)+`}`, http.StatusOK); res.Affected != 1 || status(e1) == "inactive" {
		t.Fatalf("owner activate = %+v", res)
	}

	// Tags: added once, removed case-insensitively, others kept.
	h.exec(`UPDATE scope_targets SET tags = ARRAY['keep'] WHERE id = $1`, e2)
	if res = act(owner, `{"action":"add_tags","target_ids":`+ids(e2, e3)+`,"tags":["web","keep"]}`, http.StatusOK); res.Affected != 2 {
		t.Fatalf("add tags = %+v", res)
	}
	tags := func(id string) string {
		t.Helper()
		var s string
		if err := h.db.QueryRowContext(ctx, `SELECT array_to_string(tags, ',') FROM scope_targets WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if tags(e2) != "keep,web" || tags(e3) != "web,keep" {
		t.Fatalf("tags e2=%q e3=%q", tags(e2), tags(e3))
	}
	act(owner, `{"action":"remove_tags","target_ids":`+ids(e2)+`,"tags":["WEB"]}`, http.StatusOK)
	if tags(e2) != "keep" {
		t.Fatalf("remove tags left %q", tags(e2))
	}

	// Intensity: through the single-change rules.
	if res = act(owner, `{"action":"set_max_tier","target_ids":`+ids(e3)+`,"max_tier":"t0"}`, http.StatusOK); res.Affected != 1 {
		t.Fatalf("set tier = %+v", res)
	}
	var tier int
	if err := h.db.QueryRowContext(ctx, `SELECT max_tier FROM scope_targets WHERE id = $1`, e3).Scan(&tier); err != nil || tier != 0 {
		t.Fatalf("max tier = %d %v", tier, err)
	}
}

// The shared provider filter: the providers the organization's entries name,
// and the list narrowed to one of them; another organization's entries are
// neither counted nor listed.
func TestScopeTargetProviderFilter_DB(t *testing.T) {
	h := newChangeAuditHarness(t)
	fx := microsoft365Fixture(t)
	org, other := h.tenant(), h.tenant()
	owner, otherOwner := h.member(org, "owner"), h.member(other, "owner")
	reader := h.member(org, "viewer")
	h.customRoleMember(reader, org, permission.ScopeRead)
	h.mintToken(&reader, org)
	insert := func(tenantID, typ, pattern, status string) string {
		t.Helper()
		var id string
		if err := h.db.QueryRowContext(context.Background(), `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin)
			VALUES ($1, $2, $3, $4, 'manual') RETURNING id`, tenantID, typ, pattern, status).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	mine := insert(org, "cidr", fx.cidr, "inactive") // every status is listed
	insert(org, "domain", "*.provider-filter.example", "active")
	insert(other, "cidr", fx.cidr, "active")

	var counts handler.ScopeProviderCountsResponse
	if err := json.Unmarshal([]byte(h.expect(reader, http.MethodGet, "/api/v1/scope/targets/providers", "", http.StatusOK)), &counts); err != nil {
		t.Fatal(err)
	}
	if len(counts.Providers) != 1 || counts.Providers[0].Provider != fx.provider || counts.Providers[0].Entries != 1 {
		t.Fatalf("providers = %+v", counts.Providers)
	}
	var list handler.ScopeTargetListResponse
	q := "/api/v1/scope/targets?provider=" + url.QueryEscape(fx.provider)
	if err := json.Unmarshal([]byte(h.expect(owner, http.MethodGet, q, "", http.StatusOK)), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 1 || len(list.Data) != 1 || list.Data[0].ID != mine {
		t.Fatalf("filtered list = %+v", list)
	}
	// An unknown provider lists nothing (never everything).
	if err := json.Unmarshal([]byte(h.expect(owner, http.MethodGet, "/api/v1/scope/targets?provider=Nobody", "", http.StatusOK)), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 0 || len(list.Data) != 0 {
		t.Fatalf("unknown provider listed %d", list.Total)
	}
	// The other organization sees only its own entry.
	if err := json.Unmarshal([]byte(h.expect(otherOwner, http.MethodGet, q, "", http.StatusOK)), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 1 || list.Data[0].ID == mine {
		t.Fatalf("other tenant list = %+v", list)
	}
}

// A widening batch asks for a recent re-authentication once, before any
// entry changes; a narrowing batch does not ask.
func TestScopeBulkTargetActions_WideningNeedsStepUp_DB(t *testing.T) {
	h := newChangeAuditHarness(t, func(s *scopeapp.Service, _ *handler.ScopeHandler, _ *postgres.DB) {
		s.SetStepUpGate(middleware.RecentAuthGate{Checker: steppedUpAt(time.Now().Add(-2 * time.Hour)), Policies: sensitiveOnPolicies()})
	})
	org := h.tenant()
	owner := h.member(org, "owner")
	var a, b string
	for _, p := range []struct {
		dst     *string
		pattern string
	}{{&a, "a.bulk-stepup.example"}, {&b, "b.bulk-stepup.example"}} {
		if err := h.db.QueryRowContext(context.Background(), `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin)
			VALUES ($1, 'domain', $2, 'inactive', 'manual') RETURNING id`, org, p.pattern).Scan(p.dst); err != nil {
			t.Fatal(err)
		}
	}
	out := h.expect(owner, http.MethodPost, "/api/v1/scope/targets/bulk/actions",
		`{"action":"activate","target_ids":["`+a+`","`+b+`"]}`, http.StatusForbidden)
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal([]byte(out), &e)
	if e.Code != "STEP_UP_REQUIRED" {
		t.Fatalf("widening batch with a stale session: %s", out)
	}
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM scope_targets WHERE tenant_id = $1 AND status <> 'inactive'`, org).Scan(&n); err != nil || n != 0 {
		t.Fatalf("entries changed without step-up: %d %v", n, err)
	}
	// Tags only: no step-up.
	h.expect(owner, http.MethodPost, "/api/v1/scope/targets/bulk/actions",
		`{"action":"add_tags","target_ids":["`+a+`"],"tags":["x"]}`, http.StatusOK)
}
