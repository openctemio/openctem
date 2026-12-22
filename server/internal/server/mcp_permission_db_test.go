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
		if out := prompt("pentest:campaigns:read", "pentest:findings:read"); !strings.Contains(out, "pentest-title") {
			t.Errorf("%s lost its findings: %.600s", name, out)
		}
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
