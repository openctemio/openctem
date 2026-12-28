package routes

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// The out-of-scope list (docs/specs/out-of-scope-list.md): order by end, the
// filters by end and reason, what is redundant, and how many assets a rule
// takes out; never another organization's rules or assets.
func TestScopeExclusionList_EndSortAndFilters_DB(t *testing.T) {
	h := newChangeAuditHarness(t, func(s *scopeapp.Service, _ *handler.ScopeHandler, db *postgres.DB) {
		cov := postgres.NewScopeCoverageRepository(db)
		s.SetCoverage(cov, unrestrictedScope{})
		s.SetExclusionMatches(cov)
	})
	org, other := h.tenant(), h.tenant()
	owner, reader, none := h.member(org, "owner"), h.member(org, "viewer"), h.member(org, "viewer")
	h.customRoleMember(reader, org, permission.ScopeRead)
	h.mintToken(&reader, org)
	h.customRoleMember(none, org, permission.AssetsRead)
	h.mintToken(&none, org)
	otherOwner := h.member(other, "owner")
	id := map[string]string{}
	rule := func(tenant, typ, pattern, kind, ends, status string) {
		t.Helper()
		var got, prefix string
		if typ == "path" {
			prefix = pattern[strings.Index(pattern, "/"):]
		}
		if err := h.db.QueryRowContext(t.Context(), `INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, created_by, kind, expires_at, path_prefix)
			VALUES ($1, $2, $3, 'r', $4, 'a', now(), 'c', $5, now() + NULLIF($6, '')::interval, NULLIF($7, '')) RETURNING id::text`,
			tenant, typ, pattern, status, kind, ends, prefix).Scan(&got); err != nil {
			t.Fatal(err)
		}
		id[pattern] = got
	}
	rule(org, "domain", "*.list.example.com", "not_ours", "", "active")
	rule(org, "domain", "a.list.example.com", "not_ours", "", "active")
	rule(org, "domain", "soon.example.org", "do_not_scan", "3 days", "active")
	rule(org, "domain", "later.example.org", "do_not_scan", "20 days", "active")
	rule(org, "domain", "gone.example.org", "do_not_scan", "-1 day", "active")
	rule(org, "path", "shop.example.org/checkout", "do_not_scan", "", "active")
	rule(other, "domain", "*.example.com", "not_ours", "", "active")
	for _, n := range []string{"a.list.example.com", "b.list.example.com"} {
		h.exec(`INSERT INTO assets (tenant_id, name, asset_type, status) VALUES ($1, $2, 'subdomain', 'active'), ($3, $2, 'subdomain', 'active')`, org, n, other)
	}

	list := func(q string) (handler.ScopeExclusionListResponse, []string) {
		t.Helper()
		var out handler.ScopeExclusionListResponse
		if err := json.Unmarshal([]byte(h.expect(reader, http.MethodGet, "/api/v1/scope/exclusions?"+q, "", http.StatusOK)), &out); err != nil {
			t.Fatal(err)
		}
		names := make([]string, len(out.Data))
		for i, e := range out.Data {
			names[i] = e.Pattern
		}
		return out, names
	}
	want := func(q string, names ...string) handler.ScopeExclusionListResponse {
		t.Helper()
		out, got := list(q)
		if !slices.Equal(got, names) {
			t.Fatalf("%s = %v, want %v", q, got, names)
		}
		return out
	}
	want("ends_within_days=7", "soon.example.org")
	want("ends_within_days=30&sort=-expires_at", "later.example.org", "soon.example.org")
	want("kinds=do_not_scan&sort=expires_at&statuses=active&types=domain", "gone.example.org", "soon.example.org", "later.example.org")
	want("kinds=not_ours&sort=pattern", "*.list.example.com", "a.list.example.com")
	if out := want("covered=true", "a.list.example.com"); out.Data[0].CoveredBy == nil || out.Data[0].CoveredBy.ID != id["*.list.example.com"] {
		t.Fatalf("covered_by = %+v", out.Data[0].CoveredBy)
	}
	if out, _ := list("include=overview"); out.Overview == nil || out.Overview.EndingSoon != 2 || out.Overview.Covered != 1 {
		t.Fatalf("overview = %+v", out.Overview)
	}
	for _, q := range []string{"sort=reason", "kinds=mine", "ends_within_days=999"} {
		h.expect(reader, http.MethodGet, "/api/v1/scope/exclusions?"+q, "", http.StatusBadRequest)
	}

	// The counts: the reader's organization only, no figure for a path.
	all := id["*.list.example.com"] + "," + id["a.list.example.com"] + "," + id["shop.example.org/checkout"] + "," + id["*.example.com"]
	var got handler.ExclusionAssetsListResponse
	if err := json.Unmarshal([]byte(h.expect(reader, http.MethodGet, "/api/v1/scope/exclusions/assets?ids="+all, "", http.StatusOK)), &got); err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, c := range got.Data {
		n[c.ExclusionID] = c.Assets
	}
	if len(got.Data) != 2 || n[id["*.list.example.com"]] != 2 || n[id["a.list.example.com"]] != 1 {
		t.Fatalf("counts = %+v", got.Data)
	}
	h.expect(none, http.MethodGet, "/api/v1/scope/exclusions/assets?ids="+id["a.list.example.com"], "", http.StatusForbidden)
	h.expect(owner, http.MethodGet, "/api/v1/scope/exclusions/assets?ids=x", "", http.StatusBadRequest)
	h.expect(owner, http.MethodGet, "/api/v1/scope/exclusions/assets", "", http.StatusBadRequest)
	if body := h.expect(otherOwner, http.MethodGet, "/api/v1/scope/exclusions/assets?ids="+id["a.list.example.com"], "", http.StatusOK); body != "{\"data\":[]}\n" {
		t.Fatalf("another organization = %s", body)
	}
}
