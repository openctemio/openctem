package handler

import "testing"

// A tool that files a request, saves a draft or writes is not announced as
// read-only or safe to repeat: an application may run such a tool without
// asking its user. Only change_with is announced as deleting: it can stand
// for a tool that does.
func TestMCPToolLabelsSayWhatChangesData(t *testing.T) {
	h := newFullMCP()
	h.ListEveryTool()
	resp := wtRequest(t, h, true, allToolPerms(h), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	changes := map[string]bool{"propose_finding_status": false, "draft_pentest_finding": false, "add_finding_comment": false, "report_fix": false,
		"withdraw_request": false, "update_findings": false, "save_tasks": false, "undo_change": false, "request_retest": false, "request_severity": false, "mark_duplicate": false, toolChangeWith: false, "describe_agent": false}
	for _, tl := range resp["result"].(map[string]any)["tools"].([]any) {
		m := tl.(map[string]any)
		name, _ := m["name"].(string)
		a := m["annotations"].(map[string]any)
		_, writes := changes[name]
		changes[name] = true
		if a["readOnlyHint"] != !writes || a["idempotentHint"] != !writes || a["destructiveHint"] != (name == toolChangeWith) || a["openWorldHint"] != false {
			t.Errorf("%s is announced as %v", name, a)
		}
	}
	for name, seen := range changes {
		if !seen {
			t.Errorf("%s is not listed: the test checks nothing", name)
		}
	}
}
