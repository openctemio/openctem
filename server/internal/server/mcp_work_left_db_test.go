package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// Each number of left counts only what the person sees, and its arguments
// list exactly the findings it counted.
func TestMyWorkLeftCountsOnlyVisible(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	// Only what this test seeds.
	r.exec(`UPDATE findings SET status = 'in_progress' WHERE tenant_id = ANY($1::uuid[])`, "{"+r.tenantA.String()+","+r.tenantB.String()+"}")
	seed := func(tenantAsset [2]string, status string) string {
		id := r.uid()
		r.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			VALUES ($1::uuid, $2, $3, 'sast', 'left', 'left', 'high', $1::text, $4)`, id, tenantAsset[0], tenantAsset[1], status)
		return id
	}
	seen := [2]string{r.tenantA.String(), r.assetIn}
	want := map[string]string{}
	for queue, status := range map[string]string{"confirmed_no_owner": "confirmed", "fix_reported_not_checked": "fix_applied",
		"new_not_checked": "new", "waiting_for_input": "in_progress"} {
		want[queue] = seed(seen, status)
		// Out of the person's assets, and of another organization.
		for _, f := range []string{r.findingOut, r.findingB} {
			var of [2]string
			of[0] = r.one(`SELECT tenant_id::text FROM findings WHERE id = $1`, f)
			of[1] = r.one(`SELECT asset_id::text FROM findings WHERE id = $1`, f)
			seed(of, status)
		}
	}
	// Confirmed and theirs: somebody took it.
	owned := seed(seen, "confirmed")
	r.exec(`UPDATE findings SET assigned_to = $2 WHERE id = $1`, owned, p.id.String())
	// No AI may answer for these: they are nobody's next check.
	for _, source := range []string{"bug_bounty", "red_team", "incident", "threat_intel"} {
		for _, status := range []string{"new", "fix_applied"} {
			r.exec(`UPDATE findings SET source = $2 WHERE id = $1`, seed(seen, status), source)
		}
	}
	// Checked: only the one that waits for a person is left.
	checked := seed(seen, "new")
	for finding, result := range map[string][]string{checked: nil, want["waiting_for_input"]: {"owner_answer"}} {
		args := map[string]any{"finding_id": finding, "content": "why", "result": "real", "known_by": "code"}
		if result != nil {
			delete(args, "known_by")
			args["result"], args["needs"] = "needs_person", result
		}
		if out := r.act(p, "add_finding_comment", args); !strings.Contains(out, `"status":"done"`) {
			t.Fatalf("result: %.500s", out)
		}
	}

	// An answer about the finding is none about its fix, also when it comes late.
	if out := r.act(p, "add_finding_comment", map[string]any{"finding_id": want["fix_reported_not_checked"], "content": "late", "result": "real", "known_by": "code"}); !strings.Contains(out, `"status":"done"`) {
		t.Fatalf("result: %.500s", out)
	}

	var work struct {
		Left map[string]struct {
			Count   int64          `json:"count"`
			AtLeast bool           `json:"at_least"`
			List    map[string]any `json:"list_findings"`
		} `json:"left"`
	}
	_, body := r.appCall(p, "my_work", map[string]any{})
	if err := json.Unmarshal([]byte(toolText(t, body)), &work); err != nil {
		t.Fatal(err)
	}
	if len(work.Left) != len(want) {
		t.Fatalf("left = %+v", work.Left)
	}
	for queue, finding := range want {
		q := work.Left[queue]
		if q.Count != 1 || q.AtLeast {
			t.Errorf("%s = %+v, want 1", queue, q)
		}
		_, body := r.appCall(p, "list_findings", q.List)
		var list struct {
			Total int64 `json:"total"`
			Data  struct {
				Findings []struct {
					ID string `json:"id"`
				} `json:"findings"`
			} `json:"untrusted_data"`
		}
		text := toolText(t, body)
		if err := json.Unmarshal([]byte(text), &list); err != nil {
			t.Fatalf("%s: %v in %.500s", queue, err, text)
		}
		if len(list.Data.Findings) != 1 || list.Data.Findings[0].ID != finding || list.Total != 1 {
			t.Errorf("%s opened with %v lists %.700s, want only %s", queue, q.List, text, finding)
		}
	}
}
