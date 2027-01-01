package handler

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// findQuestion is what a person asks, and the tool that must come first. A
// tool nobody finds does not exist: one that is not in the list needs a
// question in English and one in Vietnamese (TestEveryFoundToolIsAskedFor).
type findQuestion struct{ job, want string }

var findQuestions = []findQuestion{
	{"which CVEs are being exploited right now", "list_active_cves"},
	{"CVE nào đang bị khai thác", "list_active_cves"},
	{"why is this finding a priority", "explain_finding_priority"},
	{"vì sao phát hiện này được ưu tiên", "explain_finding_priority"},
	{"take back the changes you made to my findings", "undo_change"},
	{"hoàn tác những thay đổi bạn vừa làm", "undo_change"},
	{"take back the request I sent", "withdraw_request"},
	{"rút yêu cầu tôi đã gửi", "withdraw_request"},
	{"show the findings of this task", "get_task"},
	{"mở task này xem chi tiết", "get_task"},
	{"create a remediation task and assign it to a team", "save_tasks"},
	{"create a fix task", "save_tasks"},
	{"make a new remediation task", "save_tasks"},
	{"assign this task to somebody", "save_tasks"},
	{"create a remediation task for these findings", "save_tasks"},
	{"tạo task khắc phục và giao cho một người", "save_tasks"},
	{"giao task này", "save_tasks"},
	{"tạo công việc khắc phục", "save_tasks"},
	{"tạo tác vụ và giao cho người sửa", "save_tasks"},
	{"tao tac vu va giao cho nguoi sua", "save_tasks"},
	{"what is the riskiest asset", "list_assets"},
	{"tài sản nào rủi ro nhất", "list_assets"},
	{"which status can this finding move to next", "list_finding_transitions"},
	{"phát hiện này chuyển sang trạng thái nào được", "list_finding_transitions"},
	{"what one fix would solve many findings", "list_remediation_groups"},
	{"một bản vá sửa được nhiều phát hiện nhất", "list_remediation_groups"},
	{"show possible attack paths", "get_exposure_chains"},
	{"xem đường tấn công có thể xảy ra", "get_exposure_chains"},
	{"how are we doing on ISO 27001", "compliance_posture"},
	{"tình hình tuân thủ ISO 27001", "compliance_posture"},
	{"may I test this address", "check_scope"},
	{"địa chỉ này có được phép kiểm thử không", "check_scope"},
	{"list my pentest campaigns", "list_campaigns"},
	{"các chiến dịch pentest của tôi", "list_campaigns"},
	{"rules of engagement of the campaign", "get_campaign"},
	{"quy tắc kiểm thử của chiến dịch này", "get_campaign"},
	{"findings of the campaign", "list_campaign_findings"},
	{"phát hiện của chiến dịch", "list_campaign_findings"},
	{"open one pentest finding", "get_pentest_finding"},
	{"xem chi tiết phát hiện pentest", "get_pentest_finding"},
	{"results of the pentest retests", "list_retests"},
	{"kết quả kiểm tra lại của pentest", "list_retests"},
	{"is there a template for this finding", "list_finding_templates"},
	{"có mẫu phát hiện nào không", "list_finding_templates"},
	{"figures for the pentest report", "campaign_report_stats"},
	{"số liệu cho báo cáo pentest", "campaign_report_stats"},
	{"write a pentest finding as a draft", "draft_pentest_finding"},
	{"viết bản nháp phát hiện pentest", "draft_pentest_finding"},
}

func foundTools(t *testing.T, h *MCPHandler, perms []string, job string) []string {
	t.Helper()
	args, _ := json.Marshal(map[string]string{"job": job})
	text, isErr := guideCall(t, h, true, perms, toolFind, string(args))
	if isErr {
		t.Fatalf("%q: %s", job, text)
	}
	var got struct {
		Tools []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"input_schema"`
			RunWith     string          `json:"run_with"`
		} `json:"tools"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, f := range got.Tools {
		tool := h.toolNamed(f.Name)
		if tool == nil || f.Description != tool.Description || !json.Valid(f.InputSchema) {
			t.Fatalf("%q: %s came back changed", job, f.Name)
		}
		want := f.Name
		if !tool.inList() {
			want = toolReadWith
			if tool.changesData() {
				want = toolChangeWith
			}
		}
		if f.RunWith != want {
			t.Errorf("%s runs with %s, want %s", f.Name, f.RunWith, want)
		}
		names = append(names, f.Name)
	}
	return names
}

func TestFindTools_BringsTheRightToolFirst(t *testing.T) {
	h := newFullMCP()
	first := 0
	for _, q := range findQuestions {
		got := foundTools(t, h, allToolPerms(h), q.job)
		if len(got) > 0 && got[0] == q.want {
			first++
			continue
		}
		t.Errorf("%q brings %v, want %s first", q.job, got, q.want)
	}
	t.Logf("%d of %d questions bring the right tool first", first, len(findQuestions))
}

func TestEveryFoundToolIsAskedFor(t *testing.T) {
	h := newFullMCP()
	for i := range h.tools {
		tool := &h.tools[i]
		if tool.inList() {
			continue
		}
		n := 0
		for _, q := range findQuestions {
			if q.want == tool.Name {
				n++
			}
		}
		if n < 2 {
			t.Errorf("%s left the list: add a question for it in English and one in Vietnamese", tool.Name)
		}
	}
}

// The finder names only what this connection may run, and says nothing about
// the rest.
func TestFindTools_NamesOnlyWhatMayRun(t *testing.T) {
	h := newFullMCP()
	if got := foundTools(t, h, []string{"findings:read"}, "list my pentest campaigns"); slices.Contains(got, "list_campaigns") {
		t.Errorf("a connection without the right is offered %v", got)
	}
	if got := foundTools(t, h, []string{"findings:read"}, "withdraw my request"); slices.Contains(got, "withdraw_request") {
		t.Errorf("a reading connection is offered %v", got)
	}
	if text, isErr := guideCall(t, h, true, nil, toolFind, `{"job":"zzzz qqqq"}`); isErr || !strings.Contains(text, `"tools":[]`) || !strings.Contains(text, "permission") {
		t.Errorf("nothing found: %v %s", isErr, text)
	}
	if text, isErr := guideCall(t, h, true, nil, toolFind, `{"job":" the of "}`); !isErr {
		t.Errorf("an empty job: %s", text)
	}
}

// A runner is the named tool: its rights, its confirmation, its audit entry.
func TestRunners_AreTheNamedTool(t *testing.T) {
	h := newFullMCP()
	h.groups = fakeGroups{}
	repo := withAuditRepo(h)
	direct, _ := guideCall(t, h, true, []string{"findings:read"}, "list_remediation_groups", `{}`)
	run, isErr := guideCall(t, h, true, []string{"findings:read"}, toolReadWith, `{"tool":"list_remediation_groups","arguments":{}}`)
	if isErr || run != direct {
		t.Errorf("through the runner %s, directly %s", run, direct)
	}
	if len(repo.logs) != 2 || repo.logs[1].ResourceID() != "list_remediation_groups" {
		t.Errorf("the audit entry does not name the tool: %+v", repo.logs)
	}
	refused, _ := guideCall(t, h, true, []string{"findings:read"}, toolReadWith, `{"tool":"no_such_tool"}`)
	if !strings.Contains(refused, mcpErrPermissionDenied) {
		t.Errorf("an unknown name: %s", refused)
	}
	for args, want := range map[string]string{
		`{"tool":"list_campaigns"}`:                              refused, // exists, not for this connection
		`{"tool":"read_with"}`:                                   refused,
		`{"tool":"get_task","Tool":"withdraw_request"}`:          mcpErrInvalidArgument,
		`{"tool":"list_remediation_groups","arguments":{"x":1}}`: mcpErrInvalidArgument,
	} {
		if text, isErr := guideCall(t, h, true, []string{"findings:read"}, toolReadWith, args); !isErr || !strings.Contains(text, want) {
			t.Errorf("%s: %v %s, want %s", args, isErr, text, want)
		}
	}
	for _, args := range []string{`{"tool":"withdraw_request","arguments":{}}`, `{"tool":"no_such_tool"}`} {
		if text, _ := guideCall(t, h, true, []string{"findings:read"}, toolChangeWith, args); text != refused {
			t.Errorf("%s: %s, want the one answer", args, text)
		}
	}
	// The wrong runner names the right one, but only to a connection that may
	// run the tool. For any other the answer is that of an unknown name.
	for _, c := range []struct{ runner, tool, right string }{
		{toolChangeWith, "get_task", toolReadWith}, {toolReadWith, "withdraw_request", toolChangeWith},
	} {
		args := `{"tool":"` + c.tool + `","arguments":{}}`
		if text, isErr := guideCall(t, h, true, allToolPerms(h), c.runner, args); !isErr || !strings.Contains(text, "run it with "+c.right) {
			t.Errorf("%s with %s: %s", c.tool, c.runner, text)
		}
		if text, _ := guideCall(t, h, true, []string{"assets:read"}, c.runner, args); text != refused {
			t.Errorf("%s with %s, not allowed: %s, want the one answer", c.tool, c.runner, text)
		}
	}
}

// The list holds the tools of a normal day; the names that left it still
// answer.
func TestToolList_IsTheNormalDay(t *testing.T) {
	h := newFullMCP()
	resp := wtRequest(t, h, true, allToolPerms(h), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	names := toolNames(resp)
	raw, err := json.Marshal(resp["result"])
	if err != nil {
		t.Fatal(err)
	}
	all := 0
	for i := range h.tools {
		tool := &h.tools[i]
		if names[tool.Name] != tool.inList() {
			t.Errorf("%s listed %v, want %v", tool.Name, names[tool.Name], tool.inList())
		}
		b, _ := json.Marshal(map[string]any{"name": tool.Name, "description": tool.Description, "inputSchema": tool.InputSchema})
		all += len(b)
	}
	const maxTools, maxBytes = 20, 26000
	t.Logf("list: %d tools, %d bytes; every tool: %d, %d bytes", len(names), len(raw), len(h.tools), all)
	if len(names) > maxTools || len(raw) > maxBytes {
		t.Errorf("the list has %d tools and %d bytes, at most %d and %d: a new tool belongs behind find_tools", len(names), len(raw), maxTools, maxBytes)
	}
	reading := toolNames(wtRequest(t, h, true, []string{"findings:read"}, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if reading[toolChangeWith] || !reading[toolReadWith] || !reading[toolFind] {
		t.Errorf("a reading connection gets %v", reading)
	}
}

// What an agent says about itself is stored: only a connection a person made
// has the tool, an API key does not find it, and read_with does not run it.
func TestDescribeYourself_IsNoReadingToolAndNoTeamKeysTool(t *testing.T) {
	const name = "describe_agent"
	h := newFullMCP()
	h.ListEveryTool()
	for _, person := range []bool{true, false} {
		listed := false
		resp := wtRequest(t, h, person, allToolPerms(h), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		for _, tl := range resp["result"].(map[string]any)["tools"].([]any) {
			listed = listed || tl.(map[string]any)["name"] == name
		}
		if listed != person {
			t.Errorf("a person's connection %v: listed %v", person, listed)
		}
		// The right runner is named only to a connection that may run the tool.
		want := mcpErrPermissionDenied
		if person {
			want = toolChangeWith
		}
		if text, isErr := guideCall(t, h, person, allToolPerms(h), toolReadWith, `{"tool":"describe_agent","arguments":{"skills":[]}}`); !isErr || !strings.Contains(text, want) {
			t.Errorf("a person's connection %v: read_with ran it: %s", person, text)
		}
	}
	if text, isErr := guideCall(t, h, false, allToolPerms(h), name, `{"skills":[]}`); !isErr || !strings.Contains(text, mcpErrConnectionRequired) {
		t.Errorf("an API key described an agent: %s", text)
	}
}
