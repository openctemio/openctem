package routes

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// newSelfVerifyHarness: finding A is memberA's and in progress; the people
// who may verify are read as in production (the owner is one of them).
func newSelfVerifyHarness(t *testing.T, level string) *gsHarness {
	h, _ := newEffectsHarness(t)
	h.vuln.SetClosureSettings(tenantapp.NewTenantService(postgres.NewTenantRepository(&postgres.DB{DB: h.db}), logger.NewNop()))
	if level != "" {
		h.exec(`UPDATE tenants SET settings = COALESCE(settings, '{}'::jsonb) || jsonb_build_object('closure', jsonb_build_object('proof_to_close', $2::text)) WHERE id = $1`,
			h.tenant.String(), level)
	}
	h.vuln.SetOperationStore(postgres.NewOperationRepository(&postgres.DB{DB: h.db}))
	h.vuln.SetWorkRights(testWorkRights(h.db, h.enforcer))
	h.vuln.SetVerifierDirectory(postgres.NewScopeActorRepository(&postgres.DB{DB: h.db}))
	h.exec(`UPDATE findings SET status = 'in_progress', severity = 'low', assigned_to = $2 WHERE id = $1`,
		h.findingA.String(), h.memberA.String())
	// The member holds rgVerifierPerms in the database too: a bulk change by
	// filter reads them there, not from the request.
	verifier := shared.NewID().String()
	h.exec(`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level) VALUES ($1, $2, $3, 'Verifier', 30)`,
		verifier, h.tenant.String(), "sv-"+verifier)
	for _, p := range rgVerifierPerms() {
		h.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, verifier, p)
	}
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, h.memberA.String(), h.tenant.String(), verifier)
	return h
}

func (h *gsHarness) claimFix(user shared.ID) {
	h.t.Helper()
	code, body := h.doPerms(user, rgVerifierPerms(), http.MethodPatch, "/api/v1/findings/"+h.findingA.String()+"/status",
		map[string]any{"status": "fix_applied", "resolution": "patched"})
	if code != http.StatusOK || h.statusOf(h.findingA) != "fix_applied" {
		h.t.Fatalf("claim: %d %.300s", code, body)
	}
}

type closeRoute struct {
	name, method, path string
	body               map[string]any
}

// closeRoutes is every route on which a person's word closes a finding as
// fixed.
func (h *gsHarness) closeRoutes() []closeRoute {
	id := h.findingA.String()
	filter := map[string]any{"cve_ids": []string{h.cveA}}
	return []closeRoute{
		{"verify by id", http.MethodPost, "/findings/actions/verify", map[string]any{"finding_ids": []string{id}, "note": "ok"}},
		{"verify by filter", http.MethodPost, "/findings/actions/verify", map[string]any{"filter": filter, "note": "ok"}},
		{"status", http.MethodPatch, "/findings/" + id + "/status", map[string]any{"status": "resolved", "resolution": "ok"}},
		{"bulk status by id", http.MethodPost, "/findings/bulk/status", map[string]any{"finding_ids": []string{id}, "status": "resolved", "resolution": "ok"}},
		{"bulk status by filter", http.MethodPost, "/findings/bulk/by-filter/status", map[string]any{
			"filter": map[string]any{"cve_id": h.cveA, "status": []string{"fix_applied"}}, "expected_count": 1, "status": "resolved", "resolution": "ok"}},
	}
}

// With another person asked for on every finding, the person who marked a fix
// applied closes it on no route; someone else closes it on each.
func TestSelfVerify_RefusedOnEveryRoute_DB(t *testing.T) {
	for i, name := range []string{"verify by id", "verify by filter", "status", "bulk status by id", "bulk status by filter"} {
		t.Run(name, func(t *testing.T) {
			h := newSelfVerifyHarness(t, "every")
			h.claimFix(h.memberA)
			r := h.closeRoutes()[i]
			// The proof the finding's risk may ask for is there: only who
			// closes it is in question.
			h.completeChecklistViaAPI(h.memberA, h.findingA)
			code, body := h.doPerms(h.memberA, rgVerifierPerms(), r.method, "/api/v1"+r.path, r.body)
			if s := h.statusOf(h.findingA); s != "fix_applied" || strings.Contains(body, "permission_lost") {
				t.Fatalf("want a refusal of their own fix, it is %s: %d %.300s", s, code, body)
			}
			code, body = h.doPerms(h.owner, rgVerifierPerms(), r.method, "/api/v1"+r.path, r.body)
			if s := h.statusOf(h.findingA); s != "resolved" {
				t.Fatalf("another verifier could not close it (%s): %d %.300s", s, code, body)
			}
		})
	}
}

// By default nothing new blocks: the fixer may close alone on the status
// routes, and it says so. Verify, on both routes, still means someone else.
func TestSelfVerify_NoneOnlyChangesTheRecord_DB(t *testing.T) {
	for i, name := range []string{"verify by id", "verify by filter", "status", "bulk status by id", "bulk status by filter"} {
		t.Run(name, func(t *testing.T) {
			h := newSelfVerifyHarness(t, "")
			h.exec(`UPDATE findings SET severity = 'critical' WHERE id = $1`, h.findingA.String())
			h.claimFix(h.memberA)
			h.completeChecklistViaAPI(h.memberA, h.findingA)
			r := h.closeRoutes()[i]
			code, body := h.doPerms(h.memberA, rgVerifierPerms(), r.method, "/api/v1"+r.path, r.body)
			st, how, _ := h.closure(h.findingA)
			if i < 2 {
				if st != "fix_applied" || !strings.Contains(body, "fix_claimer") {
					t.Fatalf("verified their own fix (%s): %d %.300s", st, code, body)
				}
				return
			}
			if st != "resolved" || how != "fixed/closed_by_fixer" {
				t.Fatalf("closed as %s %s, want resolved closed_by_fixer: %d %.300s", st, how, code, body)
			}
		})
	}
}

type unreadableClosure struct{}

func (unreadableClosure) GetClosureSettings(context.Context, string) (*tenant.ClosureSettings, error) {
	return nil, errors.New("settings unavailable")
}

// A level that cannot be read is the strictest one, also for a low finding: a
// failure never closes what the organization may have asked two people for. A
// level that was never set is "none" (the test above).
func TestSelfVerify_UnreadableLevelIsTheStrictest_DB(t *testing.T) {
	h := newSelfVerifyHarness(t, "none")
	h.claimFix(h.memberA)
	h.vuln.SetClosureSettings(unreadableClosure{})
	r := h.closeRoutes()[2]
	code, body := h.doPerms(h.memberA, rgVerifierPerms(), r.method, "/api/v1"+r.path, r.body)
	if s := h.statusOf(h.findingA); s != "fix_applied" || code != http.StatusForbidden || !strings.Contains(body, "VERIFIER_IS_FIX_CLAIMER") {
		t.Fatalf("the fixer closed it alone (%s): %d %.300s", s, code, body)
	}
	if code, body := h.doPerms(h.owner, rgVerifierPerms(), r.method, "/api/v1"+r.path, r.body); h.statusOf(h.findingA) != "resolved" {
		t.Fatalf("someone else could not close it: %d %.300s", code, body)
	}
}

// Taking one's own claim back and closing directly is the same close.
func TestSelfVerify_NotByRejectingFirst_DB(t *testing.T) {
	h := newSelfVerifyHarness(t, "every")
	h.claimFix(h.memberA)
	id := h.findingA.String()
	if code, body := h.doPerms(h.memberA, rgVerifierPerms(), http.MethodPost, "/api/v1/findings/actions/reject-fix",
		map[string]any{"finding_ids": []string{id}, "reason": "again"}); code != http.StatusOK || h.statusOf(h.findingA) != "in_progress" {
		t.Fatalf("take back: %d %.300s", code, body)
	}
	if code, body := h.doPerms(h.memberA, rgVerifierPerms(), http.MethodPatch, "/api/v1/findings/"+id+"/status",
		map[string]any{"status": "confirmed", "resolution": "ok"}); code != http.StatusOK {
		t.Fatalf("back to confirmed: %d %.300s", code, body)
	}
	code, body := h.doPerms(h.memberA, rgVerifierPerms(), http.MethodPatch, "/api/v1/findings/"+id+"/status",
		map[string]any{"status": "resolved", "resolution": "ok"})
	if s := h.statusOf(h.findingA); s != "confirmed" {
		t.Fatalf("closed their own fix after taking it back (%s): %d %.300s", s, code, body)
	}
}

// Someone else resolved it, but the mark "verified" still needs a person who
// did not claim the fix.
func TestSelfVerify_ClaimerCannotMarkVerified_DB(t *testing.T) {
	h := newSelfVerifyHarness(t, "every")
	h.claimFix(h.memberA)
	id := h.findingA.String()
	if code, body := h.doPerms(h.owner, rgVerifierPerms(), http.MethodPatch, "/api/v1/findings/"+id+"/status",
		map[string]any{"status": "resolved", "resolution": "ok"}); code != http.StatusOK {
		t.Fatalf("resolve: %d %.300s", code, body)
	}
	if code, body := h.doPerms(h.memberA, rgVerifierPerms(), http.MethodPost, "/api/v1/findings/"+id+"/verify", nil); code != http.StatusForbidden {
		t.Fatalf("claimer marked the fix verified: %d %.300s", code, body)
	}
}

// The transition list says why, so the interface does not offer the close.
func TestSelfVerify_TransitionsSayWhy_DB(t *testing.T) {
	h := newSelfVerifyHarness(t, "every")
	h.claimFix(h.memberA)
	_, body := h.doPerms(h.memberA, rgVerifierPerms(), http.MethodGet, "/api/v1/findings/"+h.findingA.String()+"/transitions", nil)
	if !strings.Contains(body, `"fix_claimer"`) {
		t.Fatalf("transitions do not name the reason: %.600s", body)
	}
}

// The only person who can verify still may, and so may someone whose own
// claim was followed by another person's.
func TestSelfVerify_StillAllowed_DB(t *testing.T) {
	t.Run("sole verifier", func(t *testing.T) {
		h := newSelfVerifyHarness(t, "every")
		h.exec(`UPDATE tenant_members SET status = 'suspended' WHERE tenant_id = $1 AND user_id <> $2`, h.tenant.String(), h.memberA.String())
		h.claimFix(h.memberA)
		r := h.closeRoutes()[2]
		code, body := h.doPerms(h.memberA, rgVerifierPerms(), r.method, "/api/v1"+r.path, r.body)
		if st, how, _ := h.closure(h.findingA); st != "resolved" || how != "fixed/closed_by_fixer" {
			t.Fatalf("sole verifier: %s %s: %d %.300s", st, how, code, body)
		}
	})
	t.Run("sole verifier using Verify", func(t *testing.T) {
		h := newSelfVerifyHarness(t, "every")
		h.exec(`UPDATE tenant_members SET status = 'suspended' WHERE tenant_id = $1 AND user_id <> $2`, h.tenant.String(), h.memberA.String())
		h.claimFix(h.memberA)
		h.completeChecklistViaAPI(h.memberA, h.findingA)
		r := h.closeRoutes()[0]
		code, body := h.doPerms(h.memberA, rgVerifierPerms(), r.method, "/api/v1"+r.path, r.body)
		if st, how, _ := h.closure(h.findingA); st != "resolved" || how != "fixed/closed_by_fixer" {
			t.Fatalf("not recorded as their own close: %s %s: %d %.300s", st, how, code, body)
		}
	})
	t.Run("a later claim by someone else", func(t *testing.T) {
		h := newSelfVerifyHarness(t, "every")
		h.claimFix(h.memberA)
		h.exec(`UPDATE findings SET status = 'in_progress', assigned_to = $2 WHERE id = $1`, h.findingA.String(), h.owner.String())
		h.claimFix(h.owner)
		r := h.closeRoutes()[2]
		if code, body := h.doPerms(h.memberA, rgVerifierPerms(), r.method, "/api/v1"+r.path, r.body); h.statusOf(h.findingA) != "resolved" {
			t.Fatalf("verifier of another person's fix refused: %d %.300s", code, body)
		}
	})
	t.Run("a claim before the finding was reopened", func(t *testing.T) {
		h := newSelfVerifyHarness(t, "every")
		h.claimFix(h.memberA)
		for _, st := range []string{"resolved", "confirmed"} {
			if code, body := h.doPerms(h.owner, rgVerifierPerms(), http.MethodPatch, "/api/v1/findings/"+h.findingA.String()+"/status",
				map[string]any{"status": st, "resolution": "ok"}); code != http.StatusOK {
				t.Fatalf("%s: %d %.300s", st, code, body)
			}
		}
		h.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, h.findingA.String(), h.owner.String())
		if code, body := h.doPerms(h.owner, rgVerifierPerms(), http.MethodPatch, "/api/v1/findings/"+h.findingA.String()+"/status",
			map[string]any{"status": "in_progress"}); code != http.StatusOK {
			t.Fatalf("restart: %d %.300s", code, body)
		}
		h.claimFix(h.owner)
		r := h.closeRoutes()[2]
		if code, body := h.doPerms(h.memberA, rgVerifierPerms(), r.method, "/api/v1"+r.path, r.body); h.statusOf(h.findingA) != "resolved" {
			t.Fatalf("an old claim still counts: %d %.300s", code, body)
		}
	})
}
