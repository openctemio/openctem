package server

// A leaked secret for a connected application, over the real endpoint
// (docs/specs/mcp-finding-details.md, R36 to R42).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// leakedKey is a made-up value of 24 characters.
const leakedKey = "hq7Tz9KpWx3LmRv5YcNd8BfG"

// partOfKey is a part of 4 characters of the value that is in text, or "".
func partOfKey(text string) string {
	low, key := strings.ToLower(text), strings.ToLower(leakedKey)
	for i := 0; i+4 <= len(key); i++ {
		if strings.Contains(low, key[i:i+4]) {
			return key[i : i+4]
		}
	}
	return ""
}

func TestMCP_LeakedSecretForAConnectedApplication(t *testing.T) {
	// Everything the server logs, read at the end.
	logs, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logs.Close() })
	t.Setenv("XO_LOG_LEVEL", "debug")
	stdout := os.Stdout
	os.Stdout = logs
	r := newMCPRequestRig(t)
	os.Stdout = stdout
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	older := r.seedFinding(r.tenantA, r.assetIn)
	const facts = `{"_secret_facts": {"length": 24, "lines": "around"}}`
	for _, f := range []string{r.findingIn, r.findingOut, r.findingB} {
		r.exec(`UPDATE findings SET source = 'secret', finding_type = 'secret', secret_type = 'stripe-access-token', rule_name = 'Stripe access token',
			title = 'Stripe token in the shop', message = 'Stripe token in the shop', file_path = 'config/shop.env', start_line = 12, end_line = 12,
			snippet = 'SHOP_KEY=********', context_snippet = E'# shop\nMODE=live\nSHOP_KEY=********', context_start_line = 10,
			description = $2, metadata = $3::jsonb WHERE id = $1`, f, "Found "+leakedKey+" in the shop.", facts)
	}
	// As a scanner older than the lines left it, with the first characters.
	r.exec(`UPDATE findings SET source = 'secret', finding_type = 'secret', secret_type = 'password', rule_name = 'Password', title = 'Old one', message = 'Old one',
		file_path = $2, start_line = 3, snippet = 'SHOP_KEY=hq7T********', description = $3 WHERE id = $1`, older, "old/"+leakedKey+"/shop.env", "It is "+leakedKey)
	r.exec(`INSERT INTO finding_comments (tenant_id, finding_id, author_id, content) VALUES ($1, $2, $3, $4)`,
		r.tenantA.String(), r.findingIn, p.id.String(), "still "+leakedKey+" on the test host")
	parts := []string{"description", "location", "evidence", "comments", "history"}
	get := func(id string) string {
		return r.answer(p, "get_finding", map[string]any{"finding_id": id, "include": parts})
	}
	clean := func(when, out string) {
		t.Helper()
		if part := partOfKey(out); part != "" {
			t.Errorf("%s: holds %q: %.2000s", when, part, out)
		}
	}
	none := func(when, reason string) {
		t.Helper()
		out := get(r.findingIn)
		if strings.Contains(out, "SHOP_KEY") || strings.Contains(out, "test host") || !strings.Contains(out, `{"part":"evidence","reason":"`+reason+`"}`) {
			t.Errorf("%s: %.900s", when, out)
		}
		clean(when, out)
	}
	none("never turned on", "off")
	r.switchDetails(r.tenantA, time.Now())
	none("on, the person did not agree", "not_consented")

	r.allowDetails(r.tenantA, p)
	out := get(r.findingIn)
	for _, want := range []string{`"rule":"Stripe access token"`, `"file":"config/shop.env"`, `"line":12`, `"where":"in_files"`, `SHOP_KEY=********`, `MODE=live`, `"first_line":10`,
		"hidden on purpose", "in the shop", "on the test host", `"part":"description","reason":"words_hidden"`, `"details_available":true`} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %s: %.2500s", want, out)
		}
	}
	clean("allowed", out)

	out = get(older)
	for _, want := range []string{`"rule":"Password"`, "SHOP_KEY=********", "a new scan may bring the lines", "old/[hidden]/shop.env", `"part":"description","reason":"secret_not_located"`} {
		if !strings.Contains(out, want) {
			t.Errorf("an older scan lacks %s: %.2500s", want, out)
		}
	}
	clean("an older scan", out)

	for name, id := range map[string]string{"another organization": r.findingB, "outside their assets": r.findingOut, "missing": r.uid()} {
		if out := get(id); !strings.Contains(out, "not_found") || strings.Contains(out, "SHOP_KEY") {
			t.Errorf("%s: %.600s", name, out)
		}
	}
	// Refused calls, their texts too.
	clean("an unknown part", r.answer(p, "get_finding", map[string]any{"finding_id": r.findingIn, "include": []string{"secret_value"}}))
	clean("the list", r.answer(p, "list_findings", map[string]any{}))
	audit := r.value(`SELECT COALESCE(string_agg(a::text, ' '), '') FROM audit_logs a WHERE tenant_id = $1`, r.tenantA.String())
	if !strings.Contains(audit, "secret_lines") || strings.Contains(audit, "SHOP_KEY") {
		t.Errorf("the audit does not name what went, or holds it: %.900s", audit)
	}
	clean("the audit", audit)
	log, err := os.ReadFile(logs.Name())
	if err != nil || len(log) == 0 {
		t.Fatalf("nothing was logged: %v", err)
	}
	clean("the log", string(log))
}

// The value in a name is not found by looking for it.
func TestMCP_ALeakedSecretIsNotFoundByItsValue(t *testing.T) {
	r := newMCPRequestRig(t)
	r.findingAt("Token "+leakedKey+" in a file", "backup/"+leakedKey+".env")
	r.exec(`UPDATE findings SET source = 'secret', finding_type = 'secret' WHERE file_path LIKE 'backup/%'`)
	p := r.person(r.tenantA, r.slugA, "fixer", mcpoauth.ScopeFindingsRead)
	ask := r.asker(p, true)
	if out := ask("list_findings", map[string]any{}); !strings.Contains(out, "Token [hidden] in a file") || partOfKey(out) != "" {
		t.Errorf("the list: %.900s", out)
	}
	for way, args := range map[string]func(s string) map[string]any{
		"search": func(s string) map[string]any { return map[string]any{"search": s} },
		"file":   func(s string) map[string]any { return map[string]any{"filter": `file_path~"` + s + `"`} },
	} {
		if got := toldApart("", leakedKey[:8], func(s string) string {
			if len(s) < 3 {
				return ""
			}
			return quietly(ask("list_findings", args(s)), s)
		}); got != "" {
			t.Errorf("%s: the answer depends on %q", way, got)
		}
	}
}

// Every tool that names a finding, a task or a group, with the value in the
// names.
func TestMCP_NoToolNamesALeakedSecretByItsValue(t *testing.T) {
	r := newMCPPermRig(t)
	r.enableAITriage(r.tenantA)
	const hash = "5f3c9a7e1b2d4f60718293a4b5c6d7e8"
	r.exec(`UPDATE findings SET source = 'secret', finding_type = 'secret', secret_type = 'stripe-access-token', title = $2::text, message = $2::text, file_path = 'config/shop.env', start_line = 3
		WHERE id = $1`, r.findingIn, "Token "+leakedKey+" in the shop")
	r.seedAIAnswer(r.tenantA, r.findingIn)
	task := r.seedTaskFor(r.findingIn, r.member.String(), "Remove "+leakedKey)
	r.exec(`INSERT INTO finding_remediation_keys (tenant_id, finding_id, remediation_key, title) VALUES ($1, $2, $3, $4)`,
		r.tenantA.String(), r.findingIn, "rotate:secret:"+hash, "Rotate the leaked stripe-access-token secret "+hash[:8])
	perms := []string{"findings:read", "findings:remediation:read"}
	for name, args := range map[string]map[string]any{
		"list_findings": {}, "get_finding": {"finding_id": r.findingIn, "include": []string{"task"}}, "list_tasks": {}, "get_task": {"task_id": task},
		"my_work": {}, "list_ai_questions": {}, "list_remediation_groups": {}, "explain_finding_priority": {"finding_id": r.findingIn},
		"list_finding_transitions": {"finding_id": r.findingIn}, "get_exposure_chains": {},
	} {
		for way, call := range map[string]struct {
			tool string
			args map[string]any
		}{"directly": {name, args}, "through read_with": {"read_with", map[string]any{"tool": name, "arguments": args}}} {
			out, _ := r.read(call.tool, call.args, perms...)
			if part := partOfKey(out); part != "" || strings.Contains(out, hash[:8]) {
				t.Errorf("%s %s holds %q: %.1500s", name, way, part, out)
			}
			switch name {
			case "list_findings", "get_finding", "list_tasks", "get_task", "my_work", "list_ai_questions":
				if !strings.Contains(out, "[hidden]") {
					t.Errorf("%s %s does not name it, so nothing is proved: %.900s", name, way, out)
				}
			case "list_remediation_groups":
				if !strings.Contains(out, "Rotate the leaked stripe-access-token secret") {
					t.Errorf("%s %s has no group: %.900s", name, way, out)
				}
			}
		}
	}
}
