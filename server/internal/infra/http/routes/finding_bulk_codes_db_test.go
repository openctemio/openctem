package routes

// Every finding a bulk change leaves alone carries a code beside the sentence
// (docs/architecture/findings-bulk-by-filter.md, "Codes").

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type codeRow struct {
	FindingID string `json:"finding_id"`
	ID        string `json:"id"`
	Code      string `json:"code"`
	Reason    string `json:"reason"`
	Person    string `json:"person"`
}

func TestBulkCodes_EveryRowSaysWhy_DB(t *testing.T) {
	h := newReviewerHarness(t)
	ann := h.member("Ann", rvVerify, rvStatus)
	bob := h.member("Bob", rvVerify, rvBulk, rvStatus)
	lead := h.member("Lead", rvVerify, rvAssign, rvBulk, rvStatus)
	taken, free, unknown := h.addFindingOnA("new", "bc1"), h.addFindingOnA("new", "bc2"), shared.NewID()
	outside, pentest := h.findingB, h.findingP
	if code, raw := h.give(ann, taken, ann, false); code != http.StatusOK {
		t.Fatalf("Ann takes it = %d %s", code, raw)
	}
	noAsset := h.member("Eve", rvVerify)
	h.losesA(noAsset)

	want := func(what string, who shared.ID, path string, body map[string]any, codes map[shared.ID]string) {
		t.Helper()
		ids := []string{}
		for id := range codes {
			ids = append(ids, id.String())
		}
		body["finding_ids"] = ids
		code, raw := h.as(who, http.MethodPost, path, body)
		var out struct {
			Rows []codeRow `json:"rows"`
		}
		if code != http.StatusOK || json.Unmarshal([]byte(raw), &out) != nil {
			t.Fatalf("%s = %d %s", what, code, raw)
		}
		got := map[string]codeRow{}
		for _, r := range out.Rows {
			got[r.FindingID] = r
			if !slices.Contains(finding.BulkRowCodes, r.Code) || r.Reason == "" {
				t.Errorf("%s: row %+v has no registered code or no sentence", what, r)
			}
		}
		for id, c := range codes {
			if got[id.String()].Code != c {
				t.Errorf("%s: %s = %+v, want %q", what, id, got[id.String()], c)
			}
		}
		if r := got[taken.String()]; r.Code == finding.BulkReviewerTaken && r.Person != "Ann" {
			t.Errorf("%s: who has the place = %q", what, r.Person)
		}
	}
	want("Bob takes them", bob, "bulk/reviewer", map[string]any{"user_id": bob.String()}, map[shared.ID]string{
		taken: "reviewer_taken", unknown: "not_found", outside: "not_found", pentest: "not_found"})
	want("frees them", bob, "bulk/reviewer", map[string]any{"free": true}, map[shared.ID]string{
		taken: "missing_permission", free: "nothing_to_change"})
	want("somebody who cannot open them", lead, "bulk/reviewer", map[string]any{"user_id": noAsset.String()}, map[shared.ID]string{
		free: "person_not_possible"})
	want("a status", bob, "bulk/status", map[string]any{"status": "in_progress"}, map[shared.ID]string{
		free: "not_allowed", unknown: "not_found", outside: "not_found", pentest: "not_found"})
	h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`,
		h.tenant.String(), h.camp.String(), bob.String())
	want("a status, now in the campaign", bob, "bulk/status", map[string]any{"status": "in_progress"}, map[shared.ID]string{
		pentest: "pentest_managed"})
	want("an assignee", lead, "bulk/assign", map[string]any{"user_id": ann.String()}, map[shared.ID]string{
		unknown: "not_found", outside: "not_found"})

	// By filter the items carry the same codes.
	code, raw := h.as(bob, http.MethodPost, "bulk/by-filter/reviewer", map[string]any{"user_id": bob.String(),
		"filter": map[string]any{"reviewer_id": ann.String()}, "expected_count": 1})
	var out struct {
		Operation struct {
			Items []codeRow `json:"items"`
		} `json:"operation"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &out) != nil || len(out.Operation.Items) != 1 ||
		out.Operation.Items[0].Code != "reviewer_taken" || out.Operation.Items[0].Person != "Ann" {
		t.Errorf("by filter = %d %s", code, raw)
	}
}
