package server

import (
	"strings"
	"testing"
)

// An application leaves a result, skips the finding by it, and cannot leave
// one on findings that stay with people, or that its person may not see.
func TestAICheckRefusedOnFindingsThatStayWithPeople(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	comment := func(finding string) string {
		return r.act(p, "add_finding_comment", map[string]any{"finding_id": finding, "content": "why", "result": "real"})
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
	if out := checked(true); !strings.Contains(out, r.findingIn) || !strings.Contains(out, `"current":true,"result":"real"}`) {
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
