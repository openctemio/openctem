package routes

import (
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// What a Fixer can do through the API: start and claim their own fix and ask
// for a decision. Every verdict route refuses them, and another team's
// finding does not exist for them.
func TestFixerRole_DB(t *testing.T) {
	h, _ := newEffectsHarness(t)
	fixer := permission.GetPermissionStringsForRole(tenant.RoleFixer)
	do := func(method, path string, body any) (int, string) {
		return h.doPerms(h.memberA, fixer, method, "/api/v1"+path, body)
	}
	own, foreign := h.findingA.String(), h.findingB.String()
	h.exec(`UPDATE findings SET status = 'confirmed', severity = 'medium', assigned_to = NULL WHERE id = $1`, own)

	// In their data scope but nobody made it theirs: not startable.
	h.exec(`DELETE FROM asset_owners WHERE asset_id = $1`, h.assetA.String())
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary') ON CONFLICT DO NOTHING`,
		h.memberA.String(), h.tenant.String(), h.assetA.String())
	if code, body := do(http.MethodPatch, "/findings/"+own+"/status", map[string]any{"status": "in_progress"}); code < 400 {
		t.Errorf("start of an unassigned finding = %d %.200s, want refused", code, body)
	}
	h.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, own, h.memberA.String())

	// Verdicts: 403 by permission, before anything else is said.
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/findings/" + own + "/verify", map[string]any{}},
		{http.MethodPatch, "/findings/" + own + "/severity", map[string]any{"severity": "low"}},
		{http.MethodPost, "/findings/" + own + "/assign", map[string]any{"user_id": h.memberA.String()}},
		{http.MethodPost, "/findings/" + own + "/duplicates", map[string]any{"finding_id": foreign}},
		{http.MethodPut, "/findings/" + own + "/tags", map[string]any{"tags": []string{"x"}}},
		{http.MethodDelete, "/findings/" + own, nil},
		{http.MethodPost, "/findings/bulk/status", map[string]any{"finding_ids": []string{own}, "status": "in_progress"}},
	} {
		if code, body := do(c.method, c.path, c.body); code != http.StatusForbidden {
			t.Errorf("%s %s = %d %.200s, want 403", c.method, c.path, code, body)
		}
	}
	// The status route opens for the fix moves only.
	for _, to := range []string{"resolved", "false_positive", "accepted", "duplicate", "new"} {
		if code, body := do(http.MethodPatch, "/findings/"+own+"/status", map[string]any{"status": to, "resolution": "note"}); code < 400 {
			t.Errorf("status %s = %d %.200s, want refused", to, code, body)
		}
	}
	if st, _, _ := h.closure(h.findingA); st != "confirmed" {
		t.Fatalf("a refused move changed the finding to %s", st)
	}

	// Another team's finding is 404 on every route, never 403.
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/findings/" + foreign},
		{http.MethodPatch, "/findings/" + foreign + "/status"},
		{http.MethodPost, "/findings/" + foreign + "/approvals"},
	} {
		if code, body := do(c.method, c.path, map[string]any{"status": "in_progress", "requested_status": "false_positive",
			"justification": "not real", "closure_reason": "detection_error"}); code != http.StatusNotFound {
			t.Errorf("%s %s = %d %.200s, want 404", c.method, c.path, code, body)
		}
	}

	// Their own work.
	if code, body := do(http.MethodPatch, "/findings/"+own+"/status", map[string]any{"status": "in_progress"}); code != http.StatusOK {
		t.Fatalf("start own fix = %d %.300s", code, body)
	}
	if code, body := do(http.MethodPatch, "/findings/"+own+"/status", map[string]any{"status": "fix_applied"}); code < 400 {
		t.Errorf("claim without a note = %d %.200s, want refused", code, body)
	}
	if code, body := do(http.MethodPatch, "/findings/"+own+"/status", map[string]any{"status": "fix_applied", "resolution": "patched the package"}); code != http.StatusOK {
		t.Fatalf("claim own fix = %d %.300s", code, body)
	}
	if n := h.statusActivities(h.findingA, h.memberA); n < 2 {
		t.Errorf("timeline entries by the fixer = %d, want one per move", n)
	}
}

// A Fixer asks for a decision and never gets to make it.
func TestFixerRole_RequestsNeverDecides_DB(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.vuln.SetApprovalRepository(postgres.NewFindingApprovalRepository(&postgres.DB{DB: h.db}))
	fixer := permission.GetPermissionStringsForRole(tenant.RoleFixer)
	own := h.findingA.String()
	h.exec(`UPDATE findings SET status = 'confirmed', severity = 'low' WHERE id = $1`, own)
	code, body := h.doPerms(h.memberA, fixer, http.MethodPost, "/api/v1/findings/"+own+"/approvals",
		map[string]any{"requested_status": "false_positive", "justification": "the path is not reachable", "closure_reason": "detection_error"})
	if code != http.StatusCreated {
		t.Fatalf("request = %d %.300s, want 201", code, body)
	}
	id := decodeID(t, body)
	if st, _, _ := h.closure(h.findingA); st != "confirmed" {
		t.Errorf("the request alone moved the finding to %s", st)
	}
	for _, verb := range []string{"approve", "reject", "self-approve"} {
		if code, body := h.doPerms(h.memberA, fixer, http.MethodPost, "/api/v1/approvals/"+id+"/"+verb, map[string]any{"reason": "mine"}); code != http.StatusForbidden {
			t.Errorf("%s = %d %.200s, want 403", verb, code, body)
		}
	}
	if code, body := h.doPerms(h.memberA, []string{"findings:read"}, http.MethodPost, "/api/v1/approvals/"+id+"/cancel", nil); code != http.StatusForbidden {
		t.Errorf("cancel without findings:request = %d %.200s, want 403", code, body)
	}
	if code, body := h.doPerms(h.memberA, fixer, http.MethodPost, "/api/v1/approvals/"+id+"/cancel", nil); code != http.StatusOK {
		t.Errorf("cancel own request = %d %.200s, want 200", code, body)
	}
}
