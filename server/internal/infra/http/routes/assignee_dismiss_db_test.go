package routes

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// assigneeOf is a restricted member with no asset of org, given the findings.
func assigneeOf(h *bulkDismissHarness, org string, approve bool, findings ...string) policyUser {
	h.t.Helper()
	u := h.member(org, "member")
	perms := []permission.Permission{permission.FindingsRead, permission.FindingsWrite, permission.FindingsBulkUpdate}
	if approve {
		perms = append(perms, permission.FindingsApprove)
	}
	h.customRoleMember(u, org, perms...)
	h.mintToken(&u, org)
	for _, f := range findings {
		h.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, f, u.id)
	}
	return u
}

// decideByID asks for false positive on one finding and returns the status of
// the request.
func decideByID(h *bulkDismissHarness, u policyUser, findingID string, want int) string {
	h.t.Helper()
	raw := h.expect(u, http.MethodPost, "/api/v1/findings/"+findingID+"/approvals/",
		`{"requested_status":"false_positive","closure_reason":"detection_error","justification":"the input is a constant"}`, want)
	var out struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil && want == http.StatusCreated {
		h.t.Fatalf("%s: %v", raw, err)
	}
	return out.Status
}

// Asking for false positive on the finding you were given needs no access to
// its asset, by id and in bulk alike: where the organization allows one
// person and the role approves, it is decided at once. A former assignee has
// nothing.
func TestAssigneeDismiss_AloneByIDAsInBulk_DB(t *testing.T) {
	h := newBulkDismissHarness(t)
	org := h.org()
	setFPLevel(h.findingApprovalHarness, org, `{"fp_approval":"off"}`)
	h.member(org, "owner")
	byID, _ := h.onAsset(org, "low")
	bulk, _ := h.onAsset(org, "low")
	gone, _ := h.onAsset(org, "low")
	u := assigneeOf(h, org, true, byID, bulk, gone)

	if got := decideByID(h, u, byID, http.StatusCreated); got != "approved" {
		t.Fatalf("by id: %q, want approved", got)
	}
	p := h.call(u, "/preview", dismissBody([]string{bulk}, map[string]any{"note": "checked"}), http.StatusOK)
	if p.Counts.Decided != 1 {
		t.Fatalf("preview: %+v", p.BulkDismissResult)
	}
	out := h.call(u, "", dismissBody([]string{bulk}, map[string]any{"note": "checked"}), http.StatusOK)
	if !idSet(out.Decided)[bulk] || out.Counts.Skipped != 0 {
		t.Fatalf("bulk: %+v", out.BulkDismissResult)
	}
	for _, id := range []string{byID, bulk} {
		if got := findingStatusOf(h.findingApprovalHarness, id); got != "false_positive" {
			t.Fatalf("%s is %s", id, got)
		}
	}

	h.exec(`UPDATE findings SET assigned_to = NULL WHERE id = $1`, gone)
	decideByID(h, u, gone, http.StatusNotFound)
	out = h.call(u, "", dismissBody([]string{gone}, map[string]any{"note": "checked"}), http.StatusOK)
	if out.Counts.Decided != 0 || skipReasons(out)[gone] != finding.BulkSkipNotFound {
		t.Fatalf("former assignee: %+v", out.BulkDismissResult)
	}
}

// A decision that needs a second person is asked for on the finding itself:
// a group takes the asset, so bulk leaves the finding out, says why, and
// still groups the others. The same holds past the daily budget.
func TestAssigneeDismiss_GroupTakesTheAsset_DB(t *testing.T) {
	h := newBulkDismissHarness(t)
	org := h.org()
	setFPLevel(h.findingApprovalHarness, org, `{"fp_approval":"all"}`)
	h.member(org, "owner")
	mine, _ := h.onAsset(org, "low")
	held, asset := h.onAsset(org, "low")
	single, _ := h.onAsset(org, "low")
	u := assigneeOf(h, org, false, mine, single)
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, u.id, org, asset)

	if got := decideByID(h, u, single, http.StatusCreated); got != "pending" {
		t.Fatalf("by id: %q, want pending", got)
	}
	ids := []string{mine, held}
	body := map[string]any{"note": "checked by hand"}
	p := h.call(u, "/preview", dismissBody(ids, body), http.StatusOK)
	if p.Counts.Grouped != 1 || skipReasons(p)[mine] != finding.BulkSkipNeedsOwnRequest {
		t.Fatalf("preview: %+v", p.BulkDismissResult)
	}
	out := h.call(u, "", dismissBody(ids, body), http.StatusOK)
	if out.Grouped == nil || out.Grouped.Count != 1 || skipReasons(out)[mine] != finding.BulkSkipNeedsOwnRequest {
		t.Fatalf("apply: %+v", out.BulkDismissResult)
	}

	setFPLevel(h.findingApprovalHarness, org, `{"fp_approval":"off"}`)
	over, _ := h.onAsset(org, "low")
	a := assigneeOf(h, org, true, over)
	h.exec(`INSERT INTO finding_bulk_dismissals (id, tenant_id, created_by, idempotency_key, request_hash,
		requested_status, closure_reason, status, decided_count)
		VALUES ($1::uuid, $2, $3, $1::uuid::text, 'h', 'false_positive', 'detection_error', 'applied', $4)`,
		uuid.NewString(), org, a.id, finding.BulkDismissDailyBudget)
	out = h.call(a, "", dismissBody([]string{over}, body), http.StatusOK)
	if out.Counts.Decided != 0 || out.Grouped != nil || skipReasons(out)[over] != finding.BulkSkipNeedsOwnRequest {
		t.Fatalf("over budget: %+v", out.BulkDismissResult)
	}
}
