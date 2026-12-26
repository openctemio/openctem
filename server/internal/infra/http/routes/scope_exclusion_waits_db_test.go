package routes

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The answer to adding an exclusion says whether it is in effect, and while
// it waits who can approve it (docs/specs/out-of-scope-waiting.md): never the
// person who asked, never somebody of another organization, no email, and
// names only for a caller who may see the members.
func TestScopeExclusionAnswer_WhoCanApprove_DB(t *testing.T) {
	h := newChangeAuditHarness(t, func(s *scopeapp.Service, sh *handler.ScopeHandler, db *postgres.DB) {
		log := logger.NewNop()
		ts := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log)
		sh.SetSettingsStore(ts)
		s.SetEntryPolicy(ts, postgres.NewMemberLifecycleRepository(db), nil)
		pol := scanpolicy.NewService(postgres.NewScanPolicyRepository(db), nil, nil, nil, nil, log)
		pol.SetSettings(ts)
		s.SetGovernance(pol)
		cov := postgres.NewScopeCoverageRepository(db)
		s.SetCoverage(cov, unrestrictedScope{})
		s.SetExclusionMatches(cov)
		s.SetApprovers(postgres.NewScopeActorRepository(db), nil, nil, nil, "")
	})
	org, other := h.tenant(), h.tenant()
	owner, admin, member := h.member(org, "owner"), h.member(org, "admin"), h.member(org, "member")
	noNames := h.member(org, "viewer")
	h.customRoleMember(noNames, org, permission.ScopeRead, permission.ScopeWrite)
	h.mintToken(&noNames, org)
	h.member(other, "owner")

	bulk := func(u policyUser, body string) handler.BulkCreateScopeExclusionsResponse {
		t.Helper()
		var out handler.BulkCreateScopeExclusionsResponse
		if err := json.Unmarshal([]byte(h.expect(u, http.MethodPost, "/api/v1/scope/exclusions/bulk", body, http.StatusOK)), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	single := func(u policyUser, body string) handler.ScopeExclusionResponse {
		t.Helper()
		var out handler.ScopeExclusionResponse
		if err := json.Unmarshal([]byte(h.expect(u, http.MethodPost, "/api/v1/scope/exclusions", body, http.StatusCreated)), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// ids fails unless the approvers are exactly want.
	ids := func(when string, a *handler.ExclusionApprovalResponse, want ...string) {
		t.Helper()
		if a == nil || a.EligibleApproverCount != len(want) || len(a.EligibleApprovers) != len(want) {
			t.Fatalf("%s: approval = %+v, want %v", when, a, want)
		}
		got := map[string]bool{}
		for _, p := range a.EligibleApprovers {
			got[p.ID] = true
		}
		for _, id := range want {
			if !got[id] {
				t.Fatalf("%s: %s is missing from %+v", when, id, a.EligibleApprovers)
			}
		}
	}

	// No approval needed: in effect at once, nobody is named.
	off := bulk(member, `{"items":[{"exclusion_type":"domain","pattern":"off.waits.example.com"}]}`)
	if off.Results[0].Status != "active" || off.Approval != nil {
		t.Fatalf("Off: %+v", off)
	}

	h.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{scan_governance}', '{"mode":"strict"}') WHERE id = $1`, org)

	asked := bulk(member, `{"items":[{"exclusion_type":"domain","pattern":"a.waits.example.com"},{"exclusion_type":"domain","pattern":"b.waits.example.com"}]}`)
	for _, r := range asked.Results {
		if r.Result != "created" || r.Status != "pending" {
			t.Fatalf("Strict: %+v", r)
		}
	}
	ids("a member asks for two", asked.Approval, owner.id, admin.id)
	one := single(member, `{"exclusion_type":"domain","pattern":"c.waits.example.com","reason":"fragile host"}`)
	if one.Status != "pending" || one.InEffect {
		t.Fatalf("Strict, one: %+v", one)
	}
	ids("a member asks for one", one.Approval, owner.id, admin.id)

	// Asked again: still pending, not "in effect".
	if again := bulk(member, `{"items":[{"exclusion_type":"domain","pattern":"a.waits.example.com"}]}`); again.Results[0].Result != "exists" || again.Results[0].Status != "pending" {
		t.Fatalf("asked again: %+v", again.Results[0])
	}

	// An approver cannot approve their own.
	ids("an administrator asks", bulk(admin, `{"items":[{"exclusion_type":"domain","pattern":"d.waits.example.com"}]}`).Approval, owner.id)

	// Without the right to see members: the count, no names.
	quiet := bulk(noNames, `{"items":[{"exclusion_type":"domain","pattern":"e.waits.example.com"}]}`).Approval
	if quiet == nil || quiet.EligibleApproverCount != 2 || quiet.EligibleApprovers != nil {
		t.Fatalf("without the members right: %+v", quiet)
	}
}
