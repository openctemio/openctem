package handler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
)

// fakeModuleGate turns modules off per tenant.
type fakeModuleGate struct {
	off map[string]map[string]bool
	// grace lists modules in read-only grace: readable, not enabled.
	grace map[string]map[string]bool
}

func (g fakeModuleGate) IsEnabled(_ context.Context, tenantID, moduleID string) bool {
	return !g.off[tenantID][moduleID] && !g.grace[tenantID][moduleID]
}

func (g fakeModuleGate) IsReadable(_ context.Context, tenantID, moduleID string) bool {
	return !g.off[tenantID][moduleID]
}

// Every MCP tool and prompt is declared under one module of the registry
// (configs/modules/<id>.yaml, `mcp`), and its Module is that module ("" for a core
// one). A new tool cannot be added without deciding it.
func TestMCP_EveryToolAndPromptFollowsTheRegistry(t *testing.T) {
	owner := map[string]string{}
	for _, d := range moduledom.Registry {
		for _, name := range d.MCP {
			owner[name] = d.ID
		}
	}
	h := newTestMCPWithPentest(&fakeFindingReader{}, &fakePentestReader{})
	h.SetAIAgentWork(nil)
	h.confirmer = &fakeConfirmer{}
	h.SetFindingStatusTool(fakeActs{}, fakeActs{})
	h.SetTaskWriter(MCPTaskServices{Tasks: fakeTaskWriter{}, Groups: fakeTaskGroups{}, Keys: fakeKeys{}})
	h.SetUndoTool(fakeActs{})
	h.SetRetestTool(&fakeRetester{})
	h.SetDuplicateTool(&fakeDuplicateMarker{})
	h.SetSeverityTool(&fakeSeverities{})
	h.SetActTools(MCPActServices{Fixes: fakeActs{}, Requests: fakeActs{}, Notifier: fakeActs{}})
	seen := map[string]bool{}
	check := func(name, module string) {
		seen[name] = true
		id, ok := owner[name]
		if !ok {
			t.Errorf("MCP %q is not in the module registry: add it to the `mcp` list of the module of its REST route", name)
			return
		}
		want := id
		if moduledom.IsCoreModule(id) {
			want = ""
		}
		if module != want {
			t.Errorf("MCP %q: Module %q, want %q (registry: %s)", name, module, want, id)
		}
	}
	for _, tool := range h.tools {
		check(tool.Name, tool.Module)
	}
	for _, p := range h.prompts {
		check(p.Name, p.Module)
	}
	for name, id := range owner {
		if !seen[name] {
			t.Errorf("registry module %s lists MCP %q, which does not exist", id, name)
		}
	}
}

func TestMCP_ModuleOffHidesAndRefuses(t *testing.T) {
	const tenantOff, tenantOn = testTenantUUID, "018f5a1e-0000-7000-8000-00000000beef"
	pr := &fakePentestReader{campaign: newTestCampaign(t)}
	h := newTestMCPWithPentest(&fakeFindingReader{}, pr)
	h.ListEveryTool()
	h.SetModuleGate(fakeModuleGate{off: map[string]map[string]bool{
		tenantOff: {moduledom.ModulePentest: true, moduledom.ModuleAttackSurface: true},
	}})
	scopes := append([]string{"pentest:campaigns:read", "pentest:findings:read"}, allReadScopes...)

	listed := func(tenant, method, key string) map[string]bool {
		t.Helper()
		_, resp := doRPCScoped(t, h, tenant, "user-1", scopes, `{"jsonrpc":"2.0","id":1,"method":"`+method+`"}`)
		if resp.Error != nil {
			t.Fatalf("%s: %+v", method, resp.Error)
		}
		var r map[string][]struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(resp.Result, &r); err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, x := range r[key] {
			out[x.Name] = true
		}
		return out
	}

	// Off: not listed. Core tools stay.
	tools := listed(tenantOff, "tools/list", "tools")
	for _, hidden := range []string{"get_campaign", "campaign_report_stats", "get_exposure_chains"} {
		if tools[hidden] {
			t.Errorf("tool %q listed with its module off", hidden)
		}
	}
	if !tools["list_findings"] || !tools["compliance_posture"] {
		t.Errorf("core or enabled tools missing: %v", tools)
	}
	for name := range listed(tenantOff, "prompts/list", "prompts") {
		if mcpPromptTwins[name].everyone == "" {
			t.Errorf("pentest prompt %s listed with pentest off", name)
		}
	}

	// Another organization is unaffected.
	if !listed(tenantOn, "tools/list", "tools")["get_campaign"] {
		t.Error("the module state of one organization changed another's tool list")
	}

	// Off: a direct call is refused without reaching the data.
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_campaign","arguments":{"id":"018f5a1e-0000-7000-8000-0000000000cc"}}}`
	_, resp := doRPCScoped(t, h, tenantOff, "user-1", scopes, body)
	if resp.Error != nil {
		t.Fatalf("tools/call: %+v", resp.Error)
	}
	if !strings.Contains(string(resp.Result), `"isError":true`) || !strings.Contains(string(resp.Result), "not enabled") {
		t.Errorf("tools/call with module off: %s", resp.Result)
	}
	if pr.gotTenant != "" {
		t.Errorf("pentest reader reached with the module off (tenant %q)", pr.gotTenant)
	}

	_, resp = doRPCScoped(t, h, tenantOff, "user-1", scopes,
		`{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"exec_summary","arguments":{"campaign_id":"018f5a1e-0000-7000-8000-0000000000cc"}}}`)
	if resp.Error == nil || !strings.Contains(resp.Error.Message, "not enabled") {
		t.Errorf("prompts/get with module off: %+v %s", resp.Error, resp.Result)
	}

	// On: the same call runs.
	_, resp = doRPCScoped(t, h, tenantOn, "user-1", scopes, body)
	if resp.Error != nil || strings.Contains(string(resp.Result), `"isError":true`) {
		t.Errorf("tools/call with module on: %+v %s", resp.Error, resp.Result)
	}
}

// In the read-only grace of a module the read tools and prompts still work
// (as the GET routes of the same data do) while a tool that changes data is
// refused.
func TestMCP_ReadToolsWorkInReadOnlyGrace(t *testing.T) {
	const tenantGrace = testTenantUUID
	pr := &fakePentestReader{campaign: newTestCampaign(t)}
	h := newTestMCPWithPentest(&fakeFindingReader{}, pr)
	h.SetModuleGate(fakeModuleGate{grace: map[string]map[string]bool{
		tenantGrace: {moduledom.ModulePentest: true},
	}})
	ctx := context.Background()
	if !h.moduleEnabled(ctx, tenantGrace, moduledom.ModulePentest, false) {
		t.Error("a read tool or prompt must work in the read-only grace")
	}
	if h.moduleEnabled(ctx, tenantGrace, moduledom.ModulePentest, true) {
		t.Error("a tool that changes data must be refused in the read-only grace")
	}

	scopes := append([]string{"pentest:campaigns:read", "pentest:findings:read"}, allReadScopes...)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_campaign","arguments":{"id":"018f5a1e-0000-7000-8000-0000000000cc"}}}`
	_, resp := doRPCScoped(t, h, tenantGrace, "user-1", scopes, body)
	if resp.Error != nil || strings.Contains(string(resp.Result), `"isError":true`) {
		t.Errorf("a read tool in the read-only grace: %+v %s", resp.Error, resp.Result)
	}
}
