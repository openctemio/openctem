package routes

// GET /api/v1/me/inbox/checklists: checklist items assigned to the caller
// with no result, one row per open campaign they are on the team of.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type checklistRows struct {
	Data []struct {
		CampaignID   string `json:"campaign_id"`
		CampaignName string `json:"campaign_name"`
		ChecklistID  string `json:"checklist_id"`
		ItemsLeft    int64  `json:"items_left"`
	} `json:"data"`
	Total int64 `json:"total"`
}

func (h *inboxHarness) checklists(t *testing.T, c inboxCaller) checklistRows {
	t.Helper()
	status, hdr, body := h.get(t, c, "/api/v1/me/inbox/checklists")
	if status != http.StatusOK {
		t.Fatalf("%s GET /me/inbox/checklists = %d: %.300s", c.name, status, body)
	}
	if cc := hdr.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	var out checklistRows
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

// campaign adds a campaign with one checklist; role "" leaves user off the team.
func (h *inboxHarness) campaign(tenant, name, status, kind, role string, user shared.ID) (campaign, list string) {
	campaign, list = shared.NewID().String(), shared.NewID().String()
	h.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name, status, type) VALUES ($1, $2, $3, $4, $5)`,
		campaign, tenant, name, status, kind)
	if role != "" {
		h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, $4)`,
			tenant, campaign, user.String(), role)
	}
	h.checklist(tenant, campaign, list, 0)
	return campaign, list
}

func (h *inboxHarness) checklist(tenant, campaign, list string, position int) {
	h.exec(`INSERT INTO pentest_campaign_checklists (id, tenant_id, campaign_id, template_ref, name, template_version, content, position)
		VALUES ($1::uuid, $2, $3, $1::text, 'list', 1, '[]', $4)`, list, tenant, campaign, position)
}

func (h *inboxHarness) item(tenant, list, status string, assignee shared.ID) {
	h.exec(`INSERT INTO pentest_campaign_checklist_items (tenant_id, checklist_id, item_id, status, assignee_id)
		VALUES ($1, $2, $3, $4, $5)`, tenant, list, shared.NewID().String(), status, assignee.String())
}

var assignedPerms = []string{permission.PentestCampaignsRead.String()} //nolint:gochecknoglobals // test fixture

func TestInboxChecklists_OwnOpenItemsOnly(t *testing.T) {
	h := newInboxHarness(t)
	tid, me := h.tenant.String(), h.memberA
	memberA := inboxCaller{"memberA", me, false, assignedPerms}

	// Nothing assigned: no row, and the summary counts 0.
	h.campaign(tid, "nothing assigned", "in_progress", "external", "tester", me)
	if got := h.checklists(t, memberA); len(got.Data) != 0 || got.Total != 0 {
		t.Fatalf("with no items = %+v, want no row", got)
	}

	// Shown: two checklists, two items left in the second and one in the
	// first; results and other people's items do not count.
	camp, first := h.campaign(tid, "a open", "in_progress", "external", "tester", me)
	second := shared.NewID().String()
	h.checklist(tid, camp, second, 1)
	h.item(tid, second, "untested", me)
	h.item(tid, second, "untested", me)
	h.item(tid, first, "untested", me)
	h.item(tid, first, "passed", me)
	h.item(tid, first, "failed", me)
	h.item(tid, first, "not_applicable", me)
	h.item(tid, first, "untested", h.owner)
	_, held := h.campaign(tid, "b on hold", "on_hold", "external", "observer", me)
	h.item(tid, held, "untested", me)

	// Left out: all have results; closed; never or no longer on the team;
	// a red team campaign the person is not in; a client, who does not read
	// checklists.
	_, done := h.campaign(tid, "all done", "in_progress", "external", "tester", me)
	h.item(tid, done, "passed", me)
	for _, status := range []string{"completed", "canceled", "archived"} {
		_, l := h.campaign(tid, "closed "+status, status, "external", "tester", me)
		h.item(tid, l, "untested", me)
	}
	removed, removedList := h.campaign(tid, "removed", "in_progress", "external", "tester", me)
	h.item(tid, removedList, "untested", me)
	h.exec(`DELETE FROM pentest_campaign_members WHERE tenant_id = $1 AND campaign_id = $2 AND user_id = $3`, tid, removed, me.String())
	_, red := h.campaign(tid, "red team", "in_progress", "red_team", "tester", h.owner)
	h.item(tid, red, "untested", me)
	_, client := h.campaign(tid, "as client", "in_progress", "external", "client", me)
	h.item(tid, client, "untested", me)

	// Another organization where the same person is on a team.
	other := shared.NewID().String()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other, "checklist-"+other)
	t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other) })
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, me.String(), other)
	_, foreign := h.campaign(other, "other organization", "in_progress", "external", "tester", me)
	h.item(other, foreign, "untested", me)

	got := h.checklists(t, memberA)
	if got.Total != 2 || len(got.Data) != 2 {
		t.Fatalf("rows = %+v, want campaigns \"a open\" and \"b on hold\"", got)
	}
	if r := got.Data[0]; r.CampaignName != "a open" || r.CampaignID != camp || r.ItemsLeft != 3 || r.ChecklistID != first {
		t.Errorf("first row = %+v, want a open, 3 left, its first checklist %s", r, first)
	}
	if r := got.Data[1]; r.CampaignName != "b on hold" || r.ItemsLeft != 1 {
		t.Errorf("second row = %+v, want b on hold, 1 left", r)
	}
	// The summary counts the same rows.
	sum := h.summary(t, memberA)
	if sum.Queues["checklists"] != 2 || sum.Total != 2 {
		t.Errorf("summary = %+v, want checklists 2 and total 2", sum)
	}

	// Without the campaign permission: empty, and no queue in the summary.
	noPerm := inboxCaller{"no campaigns", me, false, []string{permission.FindingsRead.String()}}
	if got := h.checklists(t, noPerm); got.Total != 0 || len(got.Data) != 0 {
		t.Errorf("without pentest:campaigns:read = %+v, want empty", got)
	}
	if _, ok := h.summary(t, noPerm).Queues["checklists"]; ok {
		t.Error("summary names checklists without pentest:campaigns:read")
	}
	// An organization API key (no person) gets 400.
	if status, _, body := h.get(t, inboxCaller{"api key", shared.ID{}, false, assignedPerms}, "/api/v1/me/inbox/checklists"); status != http.StatusBadRequest {
		t.Errorf("API key = %d %s, want 400", status, body)
	}
}
