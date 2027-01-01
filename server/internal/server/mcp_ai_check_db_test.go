package server

import (
	"fmt"
	"strings"
	"testing"
)

// An application leaves a result, skips the finding by it, and cannot leave
// one on findings that stay with people, or that its person may not see.
func TestAICheckRefusedOnFindingsThatStayWithPeople(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	comment := func(finding string) string {
		return r.act(p, "add_finding_comment", map[string]any{"finding_id": finding, "content": "why", "result": "real", "known_by": "code"})
	}
	count := func(finding string) string {
		return r.one(`SELECT concat((SELECT count(*) FROM finding_comments WHERE finding_id = $1), '|',
			(SELECT count(*) FROM finding_ai_results WHERE finding_id = $1))`, finding)
	}
	checked := func(v bool) string {
		return r.act(p, "list_findings", map[string]any{"ai_checked": v, "state": "open"})
	}

	if out := checked(false); !strings.Contains(out, r.findingIn) || strings.Contains(out, `"ai_check"`) {
		t.Fatalf("before: %.600s", out)
	}
	if out := comment(r.findingIn); !strings.Contains(out, `"status":"done"`) || count(r.findingIn) != "1|1" {
		t.Fatalf("result: %.600s, stored %s", out, count(r.findingIn))
	}
	if out := checked(true); !strings.Contains(out, r.findingIn) || !strings.Contains(out, `"known_by":"code","needs":[],"result":"real"}`) {
		t.Errorf("checked: %.900s", out)
	}
	if out := checked(false); strings.Contains(out, r.findingIn) {
		t.Errorf("still listed as not checked: %.600s", out)
	}
	for _, f := range []string{r.findingOut, r.findingB} {
		if out := comment(f); !strings.Contains(out, "not_found") || count(f) != "0|0" {
			t.Errorf("a finding out of sight: %.300s, stored %s", out, count(f))
		}
	}
	for _, source := range []string{"bug_bounty", "red_team", "incident", "threat_intel"} {
		f := r.seedFinding(r.tenantA, r.assetIn)
		r.exec(`UPDATE findings SET source = $2 WHERE id = $1`, f, source)
		if out := comment(f); !strings.Contains(out, "takes no result") || count(f) != "0|0" {
			t.Errorf("%s: %.400s, stored %s", source, out, count(f))
		}
	}
}

// get_finding says what stands for one finding, and shows the words behind it
// only to a connection that would also get the comments.
func TestGetFindingHasAICheck(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	comment := func(finding string, args map[string]any) string {
		args["finding_id"] = finding
		return r.act(p, "add_finding_comment", args)
	}
	get := func(finding string) string {
		_, body := r.appCall(p, "get_finding", map[string]any{"finding_id": finding})
		return body
	}
	if out := toolText(t, get(r.findingIn)); strings.Contains(out, `"ai_check"`) {
		t.Errorf("before: %.900s", out)
	}
	if out := comment(r.findingIn, map[string]any{"content": "real without a way", "result": "real"}); !strings.Contains(out, "version, response, code, setting, test, person") {
		t.Errorf("without known_by: %.600s", out)
	}
	if out := comment(r.findingIn, map[string]any{"content": "the banner says that version", "result": "real", "known_by": "version"}); !strings.Contains(out, `"result_kept":"yours"`) || strings.Contains(out, `"current"`+":{") {
		t.Errorf("first result: %.900s", out)
	}
	codes := `"ai_check":{"result":"real","known_by":"version","needs":[],`
	out := toolText(t, get(r.findingIn))
	if !strings.Contains(out, codes) || !strings.Contains(out, `"current":true,"disputed":false}`) {
		t.Errorf("codes: %.900s", out)
	}
	if strings.Contains(out, "the banner says") || strings.Contains(out, `"why"`) {
		t.Errorf("the words without the switch: %.900s", out)
	}
	r.allowDetails(r.tenantA, p)
	out = toolText(t, get(r.findingIn))
	if !strings.Contains(out, codes) || !strings.Contains(out, `"why":"the banner says that version"`) || !strings.Contains(out, `"by":"`) {
		t.Errorf("with details: %.1500s", out)
	}
	// A different result without new evidence: the earlier one is answered with.
	if got := comment(r.findingIn, map[string]any{"content": "looks filtered", "result": "false_positive", "known_by": "setting"}); !strings.Contains(got, `"result_kept":"earlier"`) ||
		!strings.Contains(got, `"disputed":true`) || !strings.Contains(got, `"known_by":"version","needs":[],"result":"real"}`) {
		t.Errorf("a different result: %.900s", got)
	}
	for _, f := range []string{r.findingOut, r.findingB} {
		if got := comment(f, map[string]any{"content": "x", "result": "real", "known_by": "code"}); !strings.Contains(got, "not_found") || strings.Contains(got, `"current"`) {
			t.Errorf("comment out of sight: %.600s", got)
		}
		if got := get(f); !strings.Contains(got, "not_found") || strings.Contains(got, "ai_check") {
			t.Errorf("get out of sight: %.600s", got)
		}
	}
}

// Sixteen findings in one call: each gets its own comment and result, those
// the person may not see or that a campaign's client reads are left and named,
// and the same call again writes nothing.
func TestMCP_ManyCommentsInOneCall(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	r.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'client')`, r.tenantA.String(), r.campaign, p.id.String())
	follower := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	entry := func(finding string, i int) map[string]any {
		return map[string]any{"finding_id": finding, "content": fmt.Sprintf("why %d", i), "result": "real", "known_by": "code"}
	}
	var mine []string
	list := []any{entry(r.findingOut, 90), entry(r.findingB, 91), map[string]any{"finding_id": r.pentest, "content": "for the team"}}
	for i := range 13 {
		f := r.seedFinding(r.tenantA, r.assetIn)
		mine = append(mine, f)
		list = append(list, entry(f, i))
		r.exec(`INSERT INTO work_item_subscriptions (tenant_id, finding_id, user_id, state, reason) VALUES ($1, $2, $3, 'subscribed', 'manual')`,
			r.tenantA.String(), f, follower.id.String())
	}
	for range 2 { // the second is the first repeated
		out := r.act(p, "add_finding_comment", map[string]any{"comments": list})
		if !strings.Contains(out, `"done":13`) || strings.Count(out, `"why":"not_found"`) != 2 || strings.Count(out, `"why":"send_alone"`) != 1 {
			t.Fatalf("answer: %.1500s", out)
		}
		for i, f := range mine {
			got := r.one(`SELECT concat((SELECT string_agg(content || visibility, ',') FROM finding_comments WHERE finding_id = $1), '|',
				(SELECT string_agg(result || (ended_at IS NULL)::text, ',') FROM finding_ai_results WHERE finding_id = $1))`, f)
			if want := fmt.Sprintf("why %dteam|realtrue", i); got != want {
				t.Errorf("finding %d stored %q, want %q", i, got, want)
			}
		}
		if n := r.one(`SELECT count(*)::text FROM finding_comments WHERE finding_id IN ($1, $2, $3)`, r.findingOut, r.findingB, r.pentest); n != "0" {
			t.Errorf("%s comments on findings that had to be left", n)
		}
		// Who follows all of them hears once, and not again when nothing new was written.
		if got := r.one(`SELECT COALESCE(string_agg(message_code || (message_params->>'count'), ','), '') FROM notifications
			WHERE tenant_id = $1 AND audience_id = $2 AND notification_type = 'finding_comment'`, r.tenantA.String(), follower.id.String()); got != "finding.comments_added13" {
			t.Errorf("the follower was told %q", got)
		}
	}
}
