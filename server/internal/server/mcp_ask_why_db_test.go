package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

// The confirmation page says where the question is switched off only when the
// person's own switch makes it (docs/specs/ai-acts.md R8m).
func TestMCP_ConfirmationSaysWhenTheOwnSwitchAsks(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "fixer", workScopes...)
	first, second := r.inProgress(r.assetIn, p.id.String()), r.inProgress(r.assetIn, p.id.String())
	r.asking(p)
	// Several findings in one call of report_fix are one link.
	out := r.act(p, "report_fix", map[string]any{"finding_ids": []string{first, second}, "note": "patched"})
	id := confirmationID(out)
	if id == "" {
		t.Fatalf("no link: %.600s", out)
	}
	if got := r.one(`SELECT count(*)::text FROM mcp_action_confirmations WHERE tenant_id = $1`, r.tenantA.String()); got != "1" {
		t.Errorf("%s confirmations for one list", got)
	}
	shown := func() bool {
		t.Helper()
		code, body := r.call(p.web, http.MethodGet, "/api/v1/mcp-access/confirmations/"+id, nil)
		var page struct {
			Own bool `json:"own_setting_asks"`
		}
		if code != http.StatusOK || json.Unmarshal([]byte(body), &page) != nil {
			t.Fatalf("%d %s", code, body)
		}
		return page.Own
	}
	if !shown() {
		t.Error("the person's switch asks, and the page does not say so")
	}
	r.setActs("ask_all", `{}`)
	if shown() {
		t.Error("the organization asks, and the page offers the person's switch")
	}
	r.setActs("normal", `{}`)
	r.exec(`UPDATE mcp_oauth_grants SET ask_first = false WHERE user_id = $1`, p.id.String())
	if shown() {
		t.Error("the switch is off, and the page offers it")
	}
}
