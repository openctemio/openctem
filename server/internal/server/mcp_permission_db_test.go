package server

// An MCP tool or prompt returns only what its connection's permissions would
// return from the REST endpoints of the same data. Real services and database.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type mcpPermRig struct {
	*xoStack
	member                          shared.ID
	assetIn, assetOut               string
	findingIn, findingOut, findingB string
	campaign, pentest               string
	cve                             string
}

func newMCPPermRig(t *testing.T) *mcpPermRig {
	h := newXOStack(t)
	r := &mcpPermRig{xoStack: h, member: shared.NewID(), cve: "CVE-2099-71234"}
	h.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'm')`, r.member.String(), r.member.String()+"@xo.test")
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, r.member.String())
	})
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, r.member.String(), h.tenantA.String())
	r.assetIn, r.assetOut = h.seedAsset(h.tenantA), h.seedAsset(h.tenantA)
	assetB := h.seedAsset(h.tenantB)
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		r.member.String(), h.tenantA.String(), r.assetIn)
	r.findingIn, r.findingOut, r.findingB = h.seedFinding(h.tenantA, r.assetIn), h.seedFinding(h.tenantA, r.assetOut), h.seedFinding(h.tenantB, assetB)
	h.exec(`UPDATE findings SET cve_id = $1 WHERE id = ANY($2::uuid[])`, r.cve, "{"+r.findingIn+","+r.findingOut+","+r.findingB+"}")
	r.campaign, r.pentest = h.uid(), h.uid()
	h.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name, tlp) VALUES ($1, $2, $3, 'amber')`, r.campaign, h.tenantA.String(), xoName("campaign"))
	h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`,
		h.tenantA.String(), r.campaign, r.member.String())
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, description, severity, status, fingerprint, pentest_campaign_id)
		VALUES ($1::uuid, $2, $3, 'pentest', 'manual', 'pentest-title', 'pentest-title', 'pentest-description', 'critical', 'confirmed', $1::text, $4)`,
		r.pentest, h.tenantA.String(), r.assetIn, r.campaign)
	return r
}

// rpc calls the MCP endpoint as a connection of the member holding perms.
func (r *mcpPermRig) rpc(method string, params any, perms ...string) string {
	r.t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, r.tenantA.String())
	ctx = context.WithValue(ctx, middleware.UserIDKey, r.member.String())
	ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderAPIKey)
	ctx = context.WithValue(ctx, middleware.FetchedPermissionsKey, perms)
	w := httptest.NewRecorder()
	r.handlers.MCP.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/mcp", strings.NewReader(string(body))))
	return w.Body.String()
}

func (r *mcpPermRig) tool(name string, args map[string]any, perms ...string) string {
	return r.rpc("tools/call", map[string]any{"name": name, "arguments": args}, perms...)
}

func TestMCP_AssetToolsNeedTheFindingsPermissionForFindings(t *testing.T) {
	r := newMCPPermRig(t)
	get := func(asset string, perms ...string) string {
		return r.tool("get_asset", map[string]any{"asset_id": asset}, perms...)
	}
	if out := get(r.assetIn, "assets:read"); strings.Contains(out, r.findingIn) || !strings.Contains(out, "permission_denied") {
		t.Errorf("get_asset shows findings without findings:read")
	}
	// The section says it is not readable: an empty list or a zero would read
	// as "no findings". The rest of the asset is there.
	out := get(r.assetIn, "assets:read")
	if !strings.Contains(out, "no access") || strings.Contains(out, `\"open\":`) || strings.Contains(out, `\"top\":`) || !strings.Contains(out, `\"overview\":`) {
		t.Errorf("the refused section does not say so: %.900s", out)
	}
	if out := r.tool("search_assets", map[string]any{"cve": r.cve}, "assets:read"); strings.Contains(out, r.assetIn) {
		t.Errorf("search_assets answers which assets have a CVE without findings:read: %.600s", out)
	}
	// With the permission both work, inside the data scope and organization.
	if out := get(r.assetIn, "assets:read", "findings:read"); !strings.Contains(out, r.findingIn) {
		t.Errorf("get_asset lost its findings: %.600s", out)
	}
	if out := r.tool("search_assets", map[string]any{"cve": r.cve}, "assets:read", "findings:read"); !strings.Contains(out, r.assetIn) {
		t.Errorf("search_assets lost its CVE filter: %.600s", out)
	}
	for _, perms := range [][]string{{"assets:read"}, {"assets:read", "findings:read"}} {
		all := get(r.assetIn, perms...) + get(r.assetOut, perms...) + r.tool("search_assets", map[string]any{"cve": r.cve}, perms...)
		if strings.Contains(all, r.findingOut) || strings.Contains(all, r.assetOut+`\",\"name`) || strings.Contains(all, r.findingB) {
			t.Errorf("%v: data outside the scope or the organization: %.600s", perms, all)
		}
	}
}

func TestMCP_CampaignPromptsNeedTheFindingsPermission(t *testing.T) {
	r := newMCPPermRig(t)
	for _, name := range []string{"exec_summary", "attack_narrative"} {
		prompt := func(perms ...string) string {
			return r.rpc("prompts/get", map[string]any{"name": name, "arguments": map[string]string{"campaign_id": r.campaign}}, perms...)
		}
		if out := prompt("pentest:campaigns:read"); strings.Contains(out, "pentest-title") || strings.Contains(out, "pentest-description") {
			t.Errorf("%s shows campaign findings without pentest:findings:read (title %v, description %v)", name,
				strings.Contains(out, "pentest-title"), strings.Contains(out, "pentest-description"))
		}
		// Refused as a whole, in words, never a summary with nothing in it.
		for _, one := range []string{"pentest:campaigns:read", "pentest:findings:read"} {
			if out := prompt(one); strings.Contains(out, "CONTEXT DATA") || !strings.Contains(out, "permission") {
				t.Errorf("%s with %s only: %.600s", name, one, out)
			}
		}
		if out := prompt("pentest:campaigns:read", "pentest:findings:read"); !strings.Contains(out, "pentest-title") {
			t.Errorf("%s lost its findings: %.600s", name, out)
		}
	}
}

func TestMCP_FindingWriteupNeedsTheTemplatesPermissionForTheTemplate(t *testing.T) {
	r := newMCPPermRig(t)
	r.exec(`UPDATE findings SET metadata = '{"owasp_category":"A01"}' WHERE id = $1`, r.pentest)
	r.exec(`INSERT INTO pentest_finding_templates (id, tenant_id, name, owasp_category, severity, category, cwe_id, description, business_impact, technical_impact, remediation)
		VALUES ($1, $2, 'house-template', 'A01', 'high', 'web', '', '', '', '', '')`,
		r.uid(), r.tenantA.String())
	prompt := func(perms ...string) string {
		return r.rpc("prompts/get", map[string]any{"name": "finding_writeup", "arguments": map[string]string{"finding_id": r.pentest}}, perms...)
	}
	if out := prompt("pentest:findings:read"); strings.Contains(out, "house-template") || !strings.Contains(out, "no access") || !strings.Contains(out, "pentest-title") {
		t.Errorf("without the templates permission: %.1500s", out)
	}
	if out := prompt("pentest:findings:read", "pentest:templates:read"); !strings.Contains(out, "house-template") || strings.Contains(out, "no access") {
		t.Errorf("with it: %.1500s", out)
	}
}

func TestMCP_CheckScopeFollowsTheScopeModule(t *testing.T) {
	r := newMCPPermRig(t)
	args := map[string]any{"target": "xo.example.com"}
	if out := r.tool("check_scope", args, "attack_surface:scope:read"); !strings.Contains(out, "decision") {
		t.Fatalf("module on: %.400s", out)
	}
	r.exec(`INSERT INTO tenant_modules (tenant_id, module_id, is_enabled) VALUES ($1, 'scope_config', false)
		ON CONFLICT (tenant_id, module_id) DO UPDATE SET is_enabled = false`, r.tenantA.String())
	r.handlers.ModuleGate.Invalidate(r.tenantA.String())
	if out := r.tool("check_scope", args, "attack_surface:scope:read"); !strings.Contains(out, "module_disabled") {
		t.Errorf("module off: %.400s", out)
	}
}

// findings:fix_apply without findings:status starts and claims a fix through
// the REST status route only. No MCP tool moves a finding for it: the one
// tool about a status files a request, and asks for findings:write or
// findings:request.
func TestMCP_FixApplyAloneMovesNoFinding(t *testing.T) {
	h := newMCPPermRig(t)
	h.exec(`UPDATE findings SET status = 'confirmed', assigned_to = $2 WHERE id = $1`, h.findingIn, h.member.String())
	perms := []string{"findings:read", "findings:fix_apply"}
	h.handlers.MCP.ListEveryTool()
	list := h.rpc("tools/list", map[string]any{}, perms...)
	if !strings.Contains(list, `"get_finding"`) {
		t.Fatalf("tools/list = %.300s, want the read tools", list)
	}
	for _, name := range []string{"propose_finding_status", "add_finding_comment"} {
		if strings.Contains(list, `"`+name+`"`) {
			t.Errorf("tools/list offers %s to findings:fix_apply", name)
		}
	}
	for _, status := range []string{"in_progress", "fix_applied", "resolved", "false_positive"} {
		out := h.tool("propose_finding_status", map[string]any{"finding_id": h.findingIn, "status": status,
			"closure_reason": "detection_error", "justification": "a note"}, perms...)
		if !strings.Contains(out, `"isError":true`) || !strings.Contains(out, "NOT DONE") {
			t.Errorf("propose %s = %.300s, want refused", status, out)
		}
	}
	var status string
	var requests int
	if err := h.db.QueryRowContext(context.Background(), `SELECT status, (SELECT count(*) FROM finding_status_approvals a WHERE a.finding_id = f.id)
		FROM findings f WHERE id = $1`, h.findingIn).Scan(&status, &requests); err != nil {
		t.Fatal(err)
	}
	if status != "confirmed" || requests != 0 {
		t.Errorf("finding is %s with %d requests, want confirmed and none", status, requests)
	}
}
