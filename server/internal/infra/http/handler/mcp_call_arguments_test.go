package handler

// What an AI application sends as the arguments of a call: read exactly, or
// refused with a text that says what is allowed, and always audited in a
// bounded entry without free text.

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

func withAuditRepo(h *MCPHandler) *fakeAuditRepo {
	repo := &fakeAuditRepo{}
	h.audit = auditapp.NewAuditService(repo, logger.NewNop())
	return repo
}

// Every call is answered and audited, whatever page number it asks for.
func TestMCPHugePageNumberIsAnsweredAndAudited(t *testing.T) {
	for _, name := range []string{"list_findings", "list_active_cves", "list_assets", "search_assets", "list_remediation_groups",
		"list_retests", "my_work", "list_campaigns", "list_campaign_findings"} {
		for _, page := range []string{"400000000000000000", "9223372036854775807", "-9223372036854775808"} {
			t.Run(name+" "+page, func(t *testing.T) {
				h := newFullMCP()
				h.groups = fakeGroups{}
				h.assets = &fakeAssetList{}
				repo := withAuditRepo(h)
				args := `{"page":` + page + `,"limit":25}`
				if name == "list_retests" || name == "list_campaign_findings" {
					args = `{"page":` + page + `,"limit":25,` + testCampaignArg + `}`
				}
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("the call panicked: %v (audit entries: %d)", r, len(repo.logs))
					}
				}()
				_, resp := doRPCScoped(t, h, testTenantUUID, wtUser, allToolPerms(h),
					`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
				if strings.Contains(string(resp.Result), mcpErrInternal) {
					t.Errorf("answer %.200s", string(resp.Result))
				}
				if len(repo.logs) != 1 {
					t.Errorf("audit entries = %d, want 1", len(repo.logs))
				}
			})
		}
	}
}

// No page number gives a negative or overflowing offset.
func TestMCPPageArgsOffset(t *testing.T) {
	for _, page := range []int{0, 1, 2, 100000, 100001, 400000000000000000, 1<<63 - 1} {
		p, err := pageArgs{Page: page, Limit: 50}.pagination()
		if err != nil {
			t.Fatal(err)
		}
		if off := p.Offset(); off < 0 || off > 100000*pagination.MaxPerPage {
			t.Errorf("page %d: offset %d", page, off)
		}
		if n, _ := pageOf(page, 50); n < 1 || n > 100000 {
			t.Errorf("page %d becomes %d", page, n)
		}
	}
}

// A tool that fails unexpectedly answers an internal error without its
// detail, and the call is still audited.
func TestMCPToolPanicIsAnsweredAndAudited(t *testing.T) {
	h := newFullMCP()
	repo := withAuditRepo(h)
	h.groups = nil // the tool dereferences it
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("the panic left the call: %v (audit entries: %d)", r, len(repo.logs))
		}
	}()
	text, isErr := callTool(t, h, wtUser, allToolPerms(h), "list_remediation_groups", `{}`)
	if !isErr || !strings.Contains(text, mcpErrInternal) || strings.Contains(text, "nil pointer") {
		t.Errorf("answer %v %s", isErr, text)
	}
	if len(repo.logs) != 1 {
		t.Errorf("audit entries = %d, want 1", len(repo.logs))
	}
}

// The audit entry keeps ids and short enum values only: no free text, no
// matter where the caller put it, and a bounded size.
func TestMCPAuditArgumentsAreBoundedAndHoldNoFreeText(t *testing.T) {
	const free = "customer free text that must not be kept"
	for name, args := range map[string]map[string]any{
		"as a name":          {free: 1},
		"in a list":          {"status": []string{free}},
		"as an enum value":   {"status": free},
		"inside an object":   {"severity": map[string]any{"x": free}},
		"as the search text": {"search": free},
		"a megabyte of it":   {"severity": strings.Repeat("a", 1<<20)},
		"a list of many":     {"status": slices.Repeat([]string{"new"}, 1<<17)},
		"a number of digits": {"limit": json.Number(strings.Repeat("9", 1<<20))},
		"many unknown names": func() map[string]any {
			m := map[string]any{}
			for i := range 5000 {
				m[strings.Repeat("k", i%900+1)+strings.Repeat("z", i/900)] = i
			}
			return m
		}(),
		"a target of its own": {"target": free},
	} {
		t.Run(name, func(t *testing.T) {
			h := newFullMCP()
			repo := withAuditRepo(h)
			raw, _ := json.Marshal(args)
			callTool(t, h, wtUser, allToolPerms(h), "list_findings", string(raw))
			if len(repo.logs) != 1 {
				t.Fatalf("audit entries = %d, want 1", len(repo.logs))
			}
			b, _ := json.Marshal(repo.logs[0].Metadata())
			if strings.Contains(string(b), free) {
				t.Error("free text from the arguments is kept in the audit entry")
			}
			if len(b) > 4*1024 {
				t.Errorf("the audit entry keeps %d bytes", len(b))
			}
		})
	}
}

// The ids and filters of a normal call stay readable in the audit entry.
func TestMCPAuditKeepsIDsAndFilters(t *testing.T) {
	h := newFullMCP()
	repo := withAuditRepo(h)
	callTool(t, h, wtUser, allToolPerms(h), "list_campaign_findings",
		`{`+testCampaignArg+`,"severity":["high","critical"],"status":"in_review","search":"login","limit":10}`)
	args, _ := repo.logs[0].Metadata()["args"].(map[string]any)
	b, _ := json.Marshal(args)
	for _, want := range []string{`"campaign_id":"018f5a1e`, `"severity":["high","critical"]`, `"status":"in_review"`, `"limit":10`, `"search":"\u003credacted\u003e"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s not in %s", want, b)
		}
	}
}

// Every tool refuses an argument it does not have, names it and lists the
// ones it takes, so an AI client corrects itself. A second spelling of a name
// is not a second way to give it.
func TestMCPUnknownArgumentIsRefused(t *testing.T) {
	h := newFullMCP()
	h.groups = fakeGroups{}
	repo := withAuditRepo(h)
	for i := range h.tools {
		tool := h.tools[i]
		text, isErr := callTool(t, h, wtUser, allToolPerms(h), tool.Name, `{"no_such_argument":"critical"}`)
		if tool.Write || tool.Propose || tool.OwnConnection {
			continue // these need a connection; their arguments are read by the same function
		}
		if !isErr || !strings.Contains(text, mcpErrInvalidArgument) || !strings.Contains(text, "no_such_argument") {
			t.Errorf("%s: %v %.200s", tool.Name, isErr, text)
		}
		for _, p := range schemaProperties(tool.InputSchema) {
			if !strings.Contains(text, p) {
				t.Errorf("%s: the refusal does not list %s: %s", tool.Name, p, text)
			}
		}
	}
	if len(repo.logs) != len(h.tools) {
		t.Errorf("audit entries = %d, want %d", len(repo.logs), len(h.tools))
	}
	for _, args := range []string{`{"severity":"low","SEVERITY":"critical"}`, `{"Severity":"low"}`, `{"severity":"low","severity":"critical"}`, `["low"]`, `"low"`} {
		if text, isErr := callTool(t, h, wtUser, allToolPerms(h), "list_findings", args); !isErr || !strings.Contains(text, mcpErrInvalidArgument) {
			t.Errorf("%s: %v %.200s", args, isErr, text)
		}
	}
	long := strings.Repeat("x", 5000)
	if text, _ := callTool(t, h, wtUser, allToolPerms(h), "get_exposure_chains", `{"`+long+`":1}`); len(text) > 1000 {
		t.Errorf("the refusal repeats %d bytes", len(text))
	}
}

// Leaving the arguments out, or sending null, is a call without arguments.
func TestMCPNoArguments(t *testing.T) {
	h := newFullMCP()
	h.groups = fakeGroups{}
	for _, args := range []string{`{}`, `null`} {
		if text, isErr := callTool(t, h, wtUser, allToolPerms(h), "list_remediation_groups", args); isErr {
			t.Errorf("%s: %s", args, text)
		}
	}
}

// mcpToolArgs is the struct a tool reads its arguments into.
var mcpToolArgs = map[string]any{
	"list_findings": findingListArgs{}, "list_active_cves": activeCVEArgs{}, "list_assets": assetListArgs{},
	"search_assets": assetSearchArgs{}, "get_asset": getAssetArgs{}, "list_campaigns": listCampaignsArgs{},
	"list_campaign_findings": campaignFindingsArgs{}, "my_work": myWorkArgs{}, "list_retests": pageArgs{},
	"list_finding_templates": templateListArgs{}, "draft_pentest_finding": draftPentestArgs{}, "add_finding_comment": addCommentArgs{},
	"report_fix": reportFixArgs{}, "update_findings": updateFindingsArgs{},
	"undo_change": undoArgs{},
}

// A schema names every argument its tool reads: a missing one would be
// refused.
func TestMCPSchemasNameEveryArgument(t *testing.T) {
	h := newFullMCP()
	args := maps.Clone(mcpToolArgs)
	for _, tool := range h.tools {
		a, ok := args[tool.Name]
		if !ok {
			continue
		}
		delete(args, tool.Name)
		props := schemaProperties(tool.InputSchema)
		for _, f := range reflect.VisibleFields(reflect.TypeOf(a)) {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name != "" && !slices.Contains(props, name) {
				t.Errorf("%s reads %s, its schema does not name it", tool.Name, name)
			}
		}
	}
	if len(args) > 0 {
		t.Errorf("tools not found: %v", args)
	}
}

func schemaProperties(schema json.RawMessage) []string {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	_ = json.Unmarshal(schema, &s)
	out := make([]string, 0, len(s.Properties))
	for k := range s.Properties {
		out = append(out, k)
	}
	return out
}

// The old name "id" of campaign_id and finding_id still works.
func TestMCPOldIDArgument(t *testing.T) {
	h := newFullMCP()
	for _, name := range []string{"get_campaign", "list_campaign_findings", "list_retests", "campaign_report_stats",
		"get_pentest_finding", "get_finding", "explain_finding_priority", "list_finding_transitions"} {
		text, _ := callTool(t, h, wtUser, allToolPerms(h), name, `{"id":"018f5a1e-0000-7000-8000-0000000000cc"}`)
		if strings.Contains(text, mcpErrInvalidArgument) {
			t.Errorf("%s: %s", name, text)
		}
	}
	if text, isErr := callTool(t, h, wtUser, allToolPerms(h), "get_campaign", `{"id":"018f5a1e-0000-7000-8000-0000000000cc",`+testCampaignArg+`}`); !isErr {
		t.Errorf("both names at once: %s", text)
	}
	if text, isErr := callTool(t, h, wtUser, allToolPerms(h), "list_findings", `{"id":"x"}`); !isErr {
		t.Errorf("a tool that never took id: %s", text)
	}
}

// A call of a tool or prompt that does not exist leaves an audit entry, under
// one fixed name, and a client that keeps inventing names cannot fill the
// trail.
func TestMCPUnknownNamesAreAuditedAndBounded(t *testing.T) {
	const free = "customer free text that must not be kept"
	for _, m := range []string{"tools/call", "prompts/get"} {
		h := newFullMCP()
		repo := withAuditRepo(h)
		call := func(user, name string) {
			_, resp := doRPCScoped(t, h, testTenantUUID, user, allReadScopes, `{"jsonrpc":"2.0","id":1,"method":"`+m+`","params":{"name":"`+name+`"}}`)
			// An unknown tool is a failed tool result; an unknown prompt is a
			// protocol error.
			if m == "tools/call" {
				if resp.Error != nil || !strings.Contains(string(resp.Result), `"isError":true`) {
					t.Fatalf("%s: answer %+v", m, resp)
				}
			} else if resp.Error == nil || resp.Error.Code != rpcInvalidParams {
				t.Fatalf("%s: answer %+v", m, resp)
			}
		}
		call(wtUser, "no_such_name")
		call(wtUser, free)
		if len(repo.logs) != 2 {
			t.Errorf("%s: audit entries = %d, want 2", m, len(repo.logs))
			continue
		}
		for _, l := range repo.logs {
			b, _ := json.Marshal(l.Metadata())
			if l.ResourceID() != "unknown" || strings.Contains(string(b)+l.Message(), free) {
				t.Errorf("%s: entry %s %s %s", m, l.ResourceID(), l.Message(), b)
			}
		}
		if b, _ := json.Marshal(repo.logs[0].Metadata()); !strings.Contains(string(b), "no_such_name") {
			t.Errorf("%s: the entry does not say what was asked: %s", m, b)
		}
		for range 500 {
			call(wtUser, "no_such_name")
		}
		if len(repo.logs) > 20 {
			t.Errorf("%s: %d audit entries for 502 calls", m, len(repo.logs))
		}
		before := len(repo.logs)
		call("018f5a1e-0000-7000-8000-0000000000dd", "no_such_name")
		if len(repo.logs) != before+1 {
			t.Errorf("%s: another caller's entry is missing", m)
		}
	}
}

// A prompt refuses an argument it does not have, like a tool.
func TestMCPPromptUnknownArgumentIsRefused(t *testing.T) {
	h := newFullMCP()
	repo := withAuditRepo(h)
	_, resp := doRPCScoped(t, h, testTenantUUID, wtUser, allToolPerms(h),
		`{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"exec_summary","arguments":{"campaignid":"x"}}}`)
	if resp.Error == nil || !strings.Contains(resp.Error.Message, "campaignid") || !strings.Contains(resp.Error.Message, "campaign_id") {
		t.Errorf("answer %+v", resp.Error)
	}
	if len(repo.logs) != 1 {
		t.Errorf("audit entries = %d, want 1", len(repo.logs))
	}
}
