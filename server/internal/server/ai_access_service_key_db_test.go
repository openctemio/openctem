package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/apikey"
	aiaccessdom "github.com/openctemio/openctem/server/pkg/domain/aiaccess"
)

// The key of a service account reaches the MCP server while the person
// accountable for the account may use AI. SECURITY: their role opens the door and
// adds nothing: the owner of the organization owns this account, and the key
// still reads only with its own scopes and the assets of the account.
func TestAIAccess_ServiceAccountKey_DB(t *testing.T) {
	h := newXOStack(t)
	tid, account, admin := h.tenantA.String(), h.uid(), h.uid()
	h.exec(`INSERT INTO users (id, email, name, kind, service_tenant_id, service_owner_id)
		VALUES ($1::uuid, 'svc-' || $1::text || '@service-accounts.invalid', 'export', 'service', $2, $3)`, account, tid, h.userA.String())
	t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, account) })
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'viewer')`, account, tid)
	// Another administrator made the key: a key ends with who made it, whatever the list says.
	h.exec(`INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@example.com', 'admin')`, admin)
	t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, admin) })
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'admin')`, admin, tid)
	in, out := h.seedAsset(h.tenantA), h.seedAsset(h.tenantA)
	seen, hidden := h.seedFinding(h.tenantA, in), h.seedFinding(h.tenantA, out)
	// The owner is given both assets, the account one of them.
	for user, assets := range map[string][]string{h.userA.String(): {in, out}, account: {in}} {
		for _, a := range assets {
			h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, user, tid, a)
		}
	}
	made, err := h.services.APIKey.Create(t.Context(), apikey.CreateInput{TenantID: tid, UserID: account, Name: "k-" + account[24:],
		Scopes: []string{"findings:read"}, ExpiresInDays: 7, CreatedBy: admin})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method string, params map[string]any) (int, string) {
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		return h.call(made.Plaintext, http.MethodPost, "/api/v1/mcp", string(body))
	}
	tool := func(name string, args map[string]any) string {
		t.Helper()
		code, body := call("tools/call", map[string]any{"name": name, "arguments": args})
		if code != http.StatusOK {
			t.Fatalf("%s: %d %.300s", name, code, body)
		}
		return body
	}
	refused := func(when string) {
		t.Helper()
		code, body := call("tools/list", nil)
		if code != http.StatusForbidden || !strings.Contains(body, "AI_ACCESS_REQUIRED") ||
			!strings.Contains(body, "person responsible for this service account") || strings.Contains(body, "You ") {
			t.Errorf("%s: %d %.400s", when, code, body)
		}
	}

	refused("the owner of the organization is not on the list")
	h.useAI(h.tenantA, h.userA, aiaccessdom.Use, h.userA)
	if code, body := call("tools/list", nil); code != http.StatusOK || strings.Contains(body, `"search_assets"`) || strings.Contains(body, `"add_finding_comment"`) {
		t.Errorf("the tools of the key: %d %.600s", code, body)
	}
	list := tool("list_findings", map[string]any{})
	if !strings.Contains(list, seen) || strings.Contains(list, hidden) {
		t.Errorf("the key does not read exactly the findings of the account: %.900s", list)
	}
	if got := tool("get_finding", map[string]any{"finding_id": hidden}); !strings.Contains(got, "not_found") {
		t.Errorf("a finding only the owner may read: %.400s", got)
	}
	if got := tool("search_assets", map[string]any{"query": "a"}); !strings.Contains(got, "permission_denied") {
		t.Errorf("a scope the key does not have: %.400s", got)
	}
	if got := tool("add_finding_comment", map[string]any{"finding_id": seen, "comment": "x"}); !strings.Contains(got, "unknown_tool") || !strings.Contains(got, "NOT DONE") {
		t.Errorf("a key wrote: %.400s", got)
	}
	h.useAI(h.tenantA, h.userA, aiaccessdom.None, h.userA)
	refused("the owner was taken off the list")
	h.useAI(h.tenantA, h.userA, aiaccessdom.Use, h.userA)
	h.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1 AND tenant_id = $2`, h.userA.String(), tid)
	refused("the owner was suspended")
	h.exec(`UPDATE tenant_members SET status = 'offboarded' WHERE user_id = $1 AND tenant_id = $2`, h.userA.String(), tid)
	refused("the owner was offboarded: the account still names them")
	h.exec(`UPDATE tenant_members SET status = 'active' WHERE user_id = $1 AND tenant_id = $2`, h.userA.String(), tid)
	if code, body := call("tools/list", nil); code != http.StatusOK {
		t.Errorf("the owner is back: %d %.300s", code, body)
	}
	h.exec(`UPDATE users SET service_owner_id = NULL WHERE id = $1`, account)
	refused("nobody is responsible")
}
