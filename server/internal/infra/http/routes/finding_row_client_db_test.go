package routes

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// toCampaign makes f a pentest finding of a campaign with that lead and that
// client.
func (h *rvHarness) toCampaign(f, lead, client shared.ID) {
	h.t.Helper()
	camp := shared.NewID().String()
	h.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, camp, h.tenant.String())
	h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'lead'), ($1, $2, $4, 'client')`,
		h.tenant.String(), camp, lead.String(), client.String())
	h.exec(`UPDATE findings SET source = 'pentest', pentest_campaign_id = $2 WHERE id = $1`, f.String(), camp)
}

// row is f as who reads it in the list, "" when it is not there.
func (h *rvHarness) row(who, f shared.ID) string {
	h.t.Helper()
	code, raw := h.as(who, http.MethodGet, "?per_page=100", nil)
	var out struct {
		Data []json.RawMessage `json:"data"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &out) != nil {
		h.t.Fatalf("GET /findings = %d %.300s", code, raw)
	}
	for _, d := range out.Data {
		if strings.Contains(string(d), `"id":"`+f.String()+`"`) {
			return string(d)
		}
	}
	return ""
}

// clientLearnsNothing reads f with its team's names, then as the client of its
// campaign: none of names, in the list or on the finding.
func (h *rvHarness) clientLearnsNothing(f, lead, client shared.ID, names ...string) {
	h.t.Helper()
	before := h.row(lead, f)
	for _, name := range names {
		if !strings.Contains(before, name) {
			h.t.Errorf("an ordinary finding does not name %s: %s", name, before)
		}
	}
	h.toCampaign(f, lead, client)
	row := h.row(client, f)
	code, one := h.as(client, http.MethodGet, f.String(), nil)
	if row == "" || code != http.StatusOK {
		h.t.Fatalf("the client does not read the finding: row %q, finding %d %s", row, code, one)
	}
	for _, name := range names {
		if strings.Contains(row, name) || strings.Contains(one, name) {
			h.t.Errorf("the client reads %s:\nrow %s\nfinding %s", name, row, one)
		}
	}
}

// The people and the AI a list row names are the organization's own affair:
// the client of a campaign reads none of them.
func TestFindingRow_CampaignClientReadsNoNames_DB(t *testing.T) {
	h := newReviewerHarness(t)
	lead, rev, client := h.member("Zlead", rvVerify, rvStatus), h.member("Zreviewer", rvVerify), h.member("Client")
	f := h.addFindingOnA("new", "row-client")
	if code, raw := h.give(rev, f, rev, false); code != http.StatusOK {
		t.Fatalf("take = %d %s", code, raw)
	}
	ctx := vialabel.With(h.ctxOf(lead), vialabel.Connected(h.tenant, lead, "https://agent.example.com/client", "Zagent"))
	if _, err := h.vuln.UpdateFindingStatus(ctx, f.String(), h.tenant.String(), finding.UpdateFindingStatusInput{
		Status: "confirmed", ActorID: lead.String(), HasVerifyPermission: true}); err != nil {
		t.Fatal(err)
	}
	asker := h.member("Zasker", rvVerify)
	h.exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, requested_by, status) VALUES ($1, $2, 'manual', $3, 'pending')`,
		h.tenant.String(), f.String(), asker.String())
	h.clientLearnsNothing(f, lead, client, "Zlead", "Zreviewer", "Zagent", "Zasker")
}
