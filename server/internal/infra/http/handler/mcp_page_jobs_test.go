package handler

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/openctemio/openctem/server/internal/app/skillpack"
)

type finderAnswer struct {
	State, Page, Text, Next string
	names                   []string
}

func askFinder(t *testing.T, h *MCPHandler, perms []string, job string) finderAnswer {
	t.Helper()
	a := finderAnswer{names: foundTools(t, h, perms, job)}
	args, _ := json.Marshal(map[string]string{"job": job})
	text, _ := guideCall(t, h, true, perms, toolFind, string(args))
	if err := json.Unmarshal([]byte(text), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// pageQuestions are jobs no tool does, with the page where a person does them.
var pageQuestions = []struct {
	state, path string
	jobs        []string
}{
	{jobPageOnly, "/scans", []string{"run a scan", "start a new vulnerability scan", "stop a scan", "schedule a weekly scan of my servers", "scan my servers",
		"scan", "create a quick scan", "chạy quét", "tạo lượt quét mới", "dừng lượt quét", "quét máy chủ này", "lên lịch quét"}},
	{jobNotBuilt, "/scans", []string{"results of the last scan", "list my scans", "kết quả quét gần nhất"}},
	{jobNotBuilt, "/remediation/tasks", []string{"create a task or ticket and assign an owner", "create a fix task", "make a new remediation task",
		"assign this task to somebody", "create a remediation task for these findings", "tạo task khắc phục và giao cho một người", "giao task này", "tạo công việc khắc phục"}},
	{jobNotBuilt, "/findings", []string{"create a ticket", "open a Jira ticket for this finding", "tạo ticket", "tạo phiếu Jira"}},
	{jobNotBuilt, "/campaigns", []string{"create a fix campaign", "tạo chiến dịch vá lỗi"}},
	{jobPageOnly, "/findings/approvals", []string{"approve this request", "reject the pending request", "duyệt yêu cầu này", "từ chối yêu cầu"}},
	{jobPageOnly, "/scope", []string{"widen the scope", "add this domain to the scope", "mở rộng phạm vi", "thêm máy này vào phạm vi"}},
	{jobPageOnly, "/findings", []string{"export", "export my findings", "export all open findings to excel", "download the findings as csv", "give me a csv file",
		"send me an excel file", "make a spreadsheet of critical findings", "xuất excel", "xuất danh sách phát hiện ra file", "tải file csv", "gửi cho tôi file excel"}},
	{jobPageOnly, "/findings", []string{"delete this finding", "xóa phát hiện này", "reveal the secret", "show me the password", "xem mật khẩu"}},
	{jobPageOnly, "/assets", []string{"merge two duplicate assets", "delete this asset", "add a new server", "gộp hai tài sản"}},
	{jobPageOnly, "/ci-cd", []string{"override the gate", "let this release through the gate", "bỏ qua gate"}},
	{jobNotBuilt, "/ci-cd", []string{"did the build pass the gate"}},
	{jobPageOnly, "/campaigns", []string{"deliver the pentest report", "publish the report to the client", "phát hành báo cáo"}},
	{jobNotBuilt, "/findings", []string{"change the severity", "hạ mức độ của phát hiện"}},
	{jobPageOnly, "/settings/members", []string{"invite a new member", "mời thành viên"}},
	{jobPageOnly, "/settings/roles", []string{"change the role of this user", "cấp quyền cho người này"}},
	{jobPageOnly, "/settings/integrations", []string{"connect jira", "kết nối Jira"}},
	{jobPageOnly, "/sensors", []string{"install a sensor", "cài sensor"}},
}

// A job no tool does is answered with that and the page, the same for a person
// who has every right and for one who has none, and with no tool that merely
// shares a word.
func TestFindTools_SaysThatNoToolDoesIt(t *testing.T) {
	h := newFullMCP()
	h.webBase = "https://app.example.com"
	used := map[*pageJob]bool{}
	for _, q := range pageQuestions {
		for _, job := range q.jobs {
			for _, perms := range [][]string{allToolPerms(h), {"findings:read"}, nil} {
				a := askFinder(t, h, perms, job)
				if u, err := url.Parse(a.Page); err != nil || a.State != q.state || u.Path != q.path || !strings.HasPrefix(a.Text, "No tool ") || len(a.names) != 0 {
					t.Errorf("%q: %+v, want %s on %s and no tool", job, a, q.state, q.path)
				}
			}
			used[h.pageJobFor(job)] = true
		}
	}
	for i := range pageJobs {
		if !used[&pageJobs[i]] {
			t.Errorf("no question for %q", pageJobs[i].text)
		}
	}
	if len(pageJobs) > 30 {
		t.Errorf("%d jobs in the table, at most 30", len(pageJobs))
	}
}

// Every page of the table is there.
func TestPageJobs_NamePagesThatExist(t *testing.T) {
	const app = "../../../../../web/src/app"
	pages := map[string]bool{}
	err := filepath.WalkDir(app, func(path string, d os.DirEntry, err error) error {
		if err == nil && d.Name() == "page.tsx" {
			rel, _ := filepath.Rel(app, filepath.Dir(path))
			pages["/"+regexp.MustCompile(`\([^)]*\)/?`).ReplaceAllString(filepath.ToSlash(rel), "")] = true
		}
		return err
	})
	if err != nil || len(pages) < 100 {
		t.Fatalf("%d pages: %v", len(pages), err)
	}
	for _, j := range pageJobs {
		if !pages[j.path] {
			t.Errorf("no page %s", j.path)
		}
	}
}

// Words of these jobs in another job change nothing.
func TestPageJobs_LeaveOtherJobsAlone(t *testing.T) {
	h := newFullMCP()
	for _, q := range findQuestions {
		if a := askFinder(t, h, allToolPerms(h), q.job); a.State != "" {
			t.Errorf("%q: %+v, want %s", q.job, a, q.want)
		}
	}
	for job, want := range map[string]string{
		"list my fix tasks":                 "list_tasks",
		"findings of this task":             "get_task",
		"danh sách task khắc phục":          "list_tasks",
		"confirm the findings of this scan": "update_findings",
	} {
		if a := askFinder(t, h, allToolPerms(h), job); len(a.names) == 0 || a.names[0] != want || a.State != "" {
			t.Errorf("%q: %+v, want %s first", job, a, want)
		}
	}
	for _, job := range []string{"create a report about scans", "findings in this file", "fix the config file", "scan findings", "findings with an open ticket", "run the scan again on this finding",
		"quét lại phát hiện này", "give me the right findings", "phát hiện mật khẩu bị lộ", "thêm người phụ trách", "sửa lỗi này", "show secret findings",
		"send a request for a false positive", "accept the risk", "đề xuất báo động giả", "add a comment for this user"} {
		if a := askFinder(t, h, allToolPerms(h), job); a.State != "" {
			t.Errorf("%q: %+v", job, a)
		}
	}
}

// A tool the caller is not offered is not hinted at: the answer is that of a
// server without the tool.
func TestFindTools_AHiddenToolIsNotHintedAt(t *testing.T) {
	const today = "No tool of this connection fits. Try other words once. Otherwise tell the user that this connection cannot do it, " +
		"and that a missing permission or a part of the platform that is off may be the reason."
	answer := func(h *MCPHandler, perms []string, job string) string {
		args, _ := json.Marshal(map[string]string{"job": job})
		text, _ := guideCall(t, h, true, perms, toolFind, string(args))
		return text
	}
	for job, hidden := range map[string]string{"list my pentest campaigns": "list_campaigns", "withdraw my request": "withdraw_request", "list tasks": "list_tasks"} {
		for _, perms := range [][]string{nil, {"findings:read"}} {
			h, without := newFullMCP(), newFullMCP()
			without.tools = slices.DeleteFunc(without.tools, func(tool mcpTool) bool { return tool.Name == hidden })
			if got, want := answer(h, perms, job), answer(without, perms, job); got != want {
				t.Errorf("%q: the hidden tool changes the answer\n%s\n%s", job, got, want)
			}
		}
	}
	if a := askFinder(t, newFullMCP(), nil, "zzzz qqqq"); a.Next != today || a.State != "" || len(a.names) != 0 {
		t.Errorf("nothing fits: %+v", a)
	}
	// One that does a job of the table: not "no tool does it", nor its name.
	h := newFullMCP()
	h.tools = append(h.tools, startScanTool())
	if a := askFinder(t, h, nil, "run a scan"); a.State != "" || a.Text != "" || a.Next != today {
		t.Errorf("run a scan without the right: %+v", a)
	}
}

func startScanTool() mcpTool {
	return mcpTool{
		Name: "start_scan", Description: "Start a scan.", InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		RequiredPerm: "scans:execute", Found: true, Find: []string{"run a scan", "chạy quét"},
		call: func(context.Context, string, json.RawMessage) (any, error) { return nil, nil },
	}
}

// A tool added for a job of the table takes its place by its own words.
func TestPageJobs_GiveWayToATool(t *testing.T) {
	h := newFullMCP()
	h.tools = append(h.tools, startScanTool())
	for _, job := range []string{"run a scan", "chạy quét"} {
		if a := askFinder(t, h, allToolPerms(h), job); len(a.names) == 0 || a.names[0] != "start_scan" || a.State != "" {
			t.Errorf("%q: %+v", job, a)
		}
	}
}

// The nearest tools come with a warning: a shared word is no promise.
func TestFindTools_NearestIsNotEnough(t *testing.T) {
	h := newFullMCP()
	if a := askFinder(t, h, allToolPerms(h), "send an email to the owner of this server"); len(a.names) == 0 || a.Next != sayNearestTools {
		t.Errorf("%+v", a)
	}
	if a := askFinder(t, h, allToolPerms(h), "withdraw the request"); len(a.names) == 0 || a.Next != "" {
		t.Errorf("a tool that names the job: %+v", a)
	}
}

// What the finder's description and the server's own text promise is there.
func TestServerText_NamesOnlyWorkWithATool(t *testing.T) {
	h := newFullMCP()
	text := h.initializeResult()["instructions"].(string)
	for _, c := range []struct{ text, before, after string }{
		{text, "find_tools finds more, for ", ". "},
		{h.toolNamed(toolFind).Description, "not in this list: ", " and more. "},
	} {
		_, rest, ok := strings.Cut(c.text, c.before)
		list, _, closed := strings.Cut(rest, c.after)
		if !ok || !closed {
			t.Fatalf("the text no longer has the list after %q", c.before)
		}
		for _, kind := range regexp.MustCompile(`, | and `).Split(list, -1) {
			a := askFinder(t, h, allToolPerms(h), kind)
			fits := slices.ContainsFunc(a.names, func(name string) bool {
				return hasAny(words(strings.ReplaceAll(name, "_", " ")), words(kind)) || len(h.toolNamed(name).saidJobs(words(kind))) > 0
			})
			if a.State != "" || !fits {
				t.Errorf("the text names %q: %+v", kind, a)
			}
		}
	}
}

// Every example of a call in every guide is one that its tool takes.
func TestGuides_EveryExampleFitsItsTool(t *testing.T) {
	h := newFullMCP()
	n, moved := 0, 0
	for _, s := range skillpack.Default.Skills {
		for _, file := range append([]string{"SKILL.md"}, s.Files...) {
			text, ok := skillpack.Default.File(s.Name, file)
			if !ok && file == "SKILL.md" {
				text, ok = s.Guide, true
			}
			if !ok {
				t.Fatalf("%s: no %s", s.Name, file)
			}
			for _, block := range skillJSONRE.FindAllStringSubmatch(text.String(), -1) {
				raw := json.RawMessage(block[1])
				for {
					var call struct {
						Tool      string
						Arguments json.RawMessage
					}
					if json.Unmarshal(raw, &call) != nil || call.Tool == "" || h.toolNamed(call.Tool) == nil {
						break // another server's tool, or the inner arguments
					}
					n++
					if call.Tool == "update_findings" {
						moved++
						var a struct{ Changes []json.RawMessage }
						if err := json.Unmarshal(call.Arguments, &a); err != nil || len(a.Changes) < 2 {
							t.Errorf("%s %s: shows update_findings without two findings in changes: %s", s.Name, file, call.Arguments)
						}
					}
					if err := fitsSchema(h.toolNamed(call.Tool), call.Arguments); err != nil {
						t.Errorf("%s %s: %s does not take %s: %v", s.Name, file, call.Tool, call.Arguments, err)
					}
					raw = call.Arguments
				}
			}
		}
	}
	if n < 20 || moved < 2 {
		t.Errorf("%d examples, %d of update_findings: the test checks nothing", n, moved)
	}
}

// fitsSchema checks args against what tools/list says about tool, and with the
// check every call gets.
func fitsSchema(tool *mcpTool, args json.RawMessage) error {
	if _, _, err := strictArgs(tool, args); err != nil {
		return err
	}
	schema, err := jsonschema.UnmarshalJSON(strings.NewReader(string(tool.InputSchema)))
	if err != nil {
		return err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("tool.json", schema); err != nil {
		return err
	}
	compiled, err := c.Compile("tool.json")
	if err != nil {
		return err
	}
	value, err := jsonschema.UnmarshalJSON(strings.NewReader(string(args)))
	if err != nil {
		return err
	}
	return compiled.Validate(value)
}

// The link of a list opens the page with the filter that list used.
func TestFindingsListLink_IsTheSameFilter(t *testing.T) {
	h := &MCPHandler{webBase: "https://app.example.com"}
	kev, info := true, false
	link := h.findingsListURL(findingListArgs{State: "open", KEV: &kev, PriorityClass: "p0,p1", Assignee: "me", ExclPractice: "compliance", Informational: &info, Limit: 5, Page: 3}, wtTenant)
	u, err := url.Parse(link)
	if err != nil || u.Path != "/findings" {
		t.Fatalf("%q: %v", link, err)
	}
	q := u.Query()
	for k, want := range map[string]string{"state": "open", "is_in_kev": "true", "priority_class": "P0,P1", "related_to": "me", "practice_not": "compliance", "informational": "false"} {
		if q.Get(k) != want {
			t.Errorf("%s=%q, want %q", k, q.Get(k), want)
		}
	}
	if q.Has("page") || q.Has("per_page") {
		t.Errorf("the link opens a page in the middle: %s", link)
	}
	if u, _ := url.Parse(h.findingsListURL(findingListArgs{Filter: "severity=high or kev=true"}, wtTenant)); u.Query().Get("fq") != "severity=high or kev=true" || u.Query().Get("state") != "all" {
		t.Errorf("text filter: %s", u)
	}
	// What the page cannot show the same way has no link.
	if got := h.findingsListURL(findingListArgs{View: "overdue"}, wtTenant); got != "" {
		t.Errorf("a saved view: %q", got)
	}
	if got := (&MCPHandler{}).findingsListURL(findingListArgs{}, wtTenant); got != "" {
		t.Errorf("no address of the console: %q", got)
	}
}
