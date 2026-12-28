package server

import (
	"encoding/json"
	"html"
	"net/http"
	"strings"
	"testing"
)

// The preview of a ticket mapping renders a finding, or a task with its
// findings: a pentest finding is shown to the people who may open it, over the
// real wiring. For anybody else it is not found, and a task's table, counts and
// priority are those of the other findings.
func TestTicketMappingPreview_FollowsThePentestCampaign_DB(t *testing.T) {
	h := newXOStack(t)
	tid := h.tenantA.String()
	asset := h.seedAsset(h.tenantA)
	campaign := h.uid()
	h.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, campaign, tid)
	finding := func(source, severity, title string, camp any) string {
		id := h.uid()
		status := "confirmed"
		if source == "pentest" {
			status = "in_review" // not published: the campaign's client may not see it
		}
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, severity, fingerprint, status, pentest_campaign_id)
			VALUES ($1::uuid, $2, $3, $4, 't', $5::text, $5::text, $6, $1::text, $8, $7)`, id, tid, asset, source, title, severity, camp, status)
		return id
	}
	const hiddenTitle, plainTitle = "HIDDEN-TITLE", "PLAIN-TITLE"
	hidden := finding("pentest", "critical", hiddenTitle, campaign)
	// A finding is the first member of one open task only.
	hiddenAlone := finding("pentest", "critical", hiddenTitle, campaign)
	plain := finding("dast", "low", plainTitle, nil)
	task := func(members ...string) string {
		id := h.seedRemediationTask(h.tenantA)
		h.exec(`UPDATE remediation_tasks SET member_count = $2, open_count = $2 WHERE id = $1`, id, len(members))
		for _, f := range members {
			h.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source) VALUES ($1, $2, $3, 'primary', 'manual')`, tid, id, f)
		}
		return id
	}
	mixed, hiddenOnly := task(plain, hidden), task(hiddenAlone)

	integration := h.seedIntegration(h.tenantA, "ticketing", "jira")
	mapping := func(kind, template string) string {
		id := h.uid()
		h.exec(`INSERT INTO ticket_mapping_profiles (id, tenant_id, integration_id, object_kind, project_key, issue_type_id, name, draft_version)
			VALUES ($1, $2, $3, $4, 'SEC', '10001', 'preview', 1)`, id, tid, integration, kind)
		spec, err := json.Marshal(map[string]any{"minimization": "full", "fields": []any{map[string]any{
			"id": "text", "source": map[string]any{"kind": "template", "template": template},
			"target":    map[string]any{"field_id": "description", "name": "Description", "schema": map[string]any{"type": "string"}},
			"direction": "out",
		}}})
		if err != nil {
			t.Fatal(err)
		}
		h.exec(`INSERT INTO ticket_mapping_versions (profile_id, tenant_id, version, state, spec) VALUES ($1, $2, 1, 'draft', $3)`, id, tid, string(spec))
		return "/api/v1/integrations/ticket-mappings/" + id + "/preview"
	}
	ofFinding := mapping("finding", "{{finding.title}}")
	ofTask := mapping("task", "count={{task.finding_count}} priority={{task.priority}} {{task.findings_table}}")

	perms := []string{"integrations:read", "integrations:manage", "findings:read"}
	outsider, lead, client := h.memberToken(perms...), h.memberToken(perms...), h.memberToken(perms...)
	for token, role := range map[string]string{lead: "lead", client: "client"} {
		claims, err := h.gen.ValidateToken(token)
		if err != nil {
			t.Fatal(err)
		}
		h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, $4)`, tid, campaign, claims.UserID, role)
	}
	for _, who := range []struct {
		name, token string
		reads       bool
	}{
		{"member outside the campaign", outsider, false},
		{"client, not published to them", client, false},
		{"campaign lead", lead, true},
		{"owner", h.tokenA, true},
	} {
		t.Run(who.name, func(t *testing.T) {
			preview := func(path, object string) (int, string) {
				code, body := h.call(who.token, http.MethodPost, path, map[string]any{"object_id": object})
				return code, previewText(t, body)
			}
			want, count, priority := http.StatusNotFound, "count=1 ", "priority=low "
			if who.reads {
				want, count, priority = http.StatusOK, "count=2 ", "priority=critical "
			}
			if code, body := preview(ofFinding, plain); code != http.StatusOK || !strings.Contains(body, plainTitle) {
				t.Fatalf("an ordinary finding: %d %s", code, body)
			}
			for name, target := range map[string][2]string{"the finding": {ofFinding, hidden}, "a task of it alone": {ofTask, hiddenOnly}} {
				if code, body := preview(target[0], target[1]); code != want || strings.Contains(body, hiddenTitle) != who.reads {
					t.Errorf("%s: %d %s, want %d", name, code, body, want)
				}
			}
			code, body := preview(ofTask, mixed)
			if code != http.StatusOK || !strings.Contains(body, plainTitle) || strings.Contains(body, hiddenTitle) != who.reads {
				t.Errorf("a task with both: %d %s, want the pentest finding shown = %v", code, body, who.reads)
			}
			if strings.Contains(body, hidden) != who.reads {
				t.Errorf("a task with both: %s, want the pentest finding's id shown = %v", body, who.reads)
			}
			if !strings.Contains(body, count) || !strings.Contains(body, priority) || strings.Contains(body, "more findings") {
				t.Errorf("a task with both: %s, want %q and %q", body, count, priority)
			}
		})
	}
	// Another organization's finding stays not found for everybody.
	other := h.seedFinding(h.tenantB, h.seedAsset(h.tenantB))
	if code, body := h.call(h.tokenA, http.MethodPost, ofFinding, map[string]any{"object_id": other}); code != http.StatusNotFound {
		t.Errorf("another organization's finding: %d %s", code, body)
	}
}

// previewText is every name and text of a preview answer as a person reads it:
// JSON decoded, entities decoded and the escapes of the ticket's markup taken
// out, so that escaping cannot hide a title from a comparison.
func previewText(t *testing.T, body string) string {
	t.Helper()
	var answer any
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		t.Fatalf("the preview answer is not JSON: %v: %s", err, body)
	}
	var out strings.Builder
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			out.WriteString(strings.ReplaceAll(html.UnescapeString(v), `\`, "") + "\n")
		case []any:
			for _, item := range v {
				walk(item)
			}
		case map[string]any:
			for name, item := range v {
				walk(name)
				walk(item)
			}
		}
	}
	walk(answer)
	return out.String()
}

func TestPreviewText_ShowsAnEscapedTitle(t *testing.T) {
	const title = "HIDDEN-TITLE <a> & b"
	for name, body := range map[string]string{
		"markup":        `{"fields":{"description":"x HIDDEN\\-TITLE \\<a\\> & b y"}}`,
		"entities":      `{"fields":{"description":"HIDDEN&#45;TITLE &lt;a&gt; &amp; b"}}`,
		"JSON escapes":  `{"issues":[{"message":"HIDDEN\u002dTITLE \u003ca\u003e \u0026 b"}]}`,
		"a field name":  `{"fields":{"HIDDEN\\-TITLE <a> & b":"x"}}`,
		"split by both": `{"fields":{"summary":"HIDDEN\\&#45;TITLE \\&lt;a&gt; & b"}}`,
	} {
		if got := previewText(t, body); !strings.Contains(got, title) {
			t.Errorf("%s: %q does not show %q", name, got, title)
		}
	}
}
