package routes

// GET /api/v1/me/inbox/checklists: checklist items assigned to the caller
// with no result, one row per open campaign they are on the team of.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type checklistRows struct {
	Data []struct {
		CampaignID    string `json:"campaign_id"`
		CampaignName  string `json:"campaign_name"`
		ChecklistID   string `json:"checklist_id"`
		ChecklistName string `json:"checklist_name"`
		ItemsLeft     int64  `json:"items_left"`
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
		VALUES ($1::uuid, $2, $3, $1::text, $5, 1, '[]', $4)`, list, tenant, campaign, position, fmt.Sprintf("list %d", position))
}

func (h *inboxHarness) item(tenant, list, status string, assignee shared.ID) {
	h.exec(`INSERT INTO pentest_campaign_checklist_items (tenant_id, checklist_id, item_id, status, assignee_id)
		VALUES ($1, $2, $3, $4, $5)`, tenant, list, shared.NewID().String(), status, assignee.String())
}

var assignedPerms = []string{ //nolint:gochecknoglobals // test fixture
	permission.PentestCampaignsRead.String(), permission.PentestFindingsWrite.String(),
}

func TestInboxChecklists_OwnOpenItemsOnly(t *testing.T) {
	h := newInboxHarness(t)
	tid, me := h.tenant.String(), h.memberA
	memberA := inboxCaller{"memberA", me, false, assignedPerms}

	// Nothing assigned: no row, and the summary counts 0.
	h.campaign(tid, "nothing assigned", "in_progress", "external", "tester", me)
	if got := h.checklists(t, memberA); len(got.Data) != 0 || got.Total != 0 {
		t.Fatalf("with no items = %+v, want no row", got)
	}

	// Shown: one row per checklist, two items left in the second and one in
	// the first; results and other people's items do not count.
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
	_, held := h.campaign(tid, "b on hold", "on_hold", "external", "lead", me)
	h.item(tid, held, "untested", me)
	// On the team through a group.
	viaGroup, viaList := h.campaign(tid, "c through a group", "planning", "external", "", me)
	group := shared.NewID().String()
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug, is_active) VALUES ($1::uuid, $2, $1::text, $1::text, TRUE)`, group, tid)
	h.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, group, me.String())
	h.exec(`INSERT INTO pentest_campaign_group_grants (tenant_id, campaign_id, group_id, role) VALUES ($1, $2, $3, 'tester')`,
		tid, viaGroup, group)
	h.item(tid, viaList, "untested", me)
	// A role that may not record a result gets no row, though the items are
	// still theirs.
	for _, role := range []string{"observer", "reviewer", "client"} {
		_, l := h.campaign(tid, "as "+role, "in_progress", "external", role, me)
		h.item(tid, l, "untested", me)
	}

	// Left out: all have results; closed; never or no longer on the team;
	// a red team campaign the person is not in.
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

	// Another organization where the same person is on a team.
	other := shared.NewID().String()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other, "checklist-"+other)
	t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other) })
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, me.String(), other)
	_, foreign := h.campaign(other, "other organization", "in_progress", "external", "tester", me)
	h.item(other, foreign, "untested", me)

	got := h.checklists(t, memberA)
	want := []struct {
		campaign, list, checklist string
		left                      int64
	}{
		{"a open", first, "list 0", 1},
		{"a open", second, "list 1", 2},
		{"b on hold", held, "list 0", 1},
		{"c through a group", viaList, "list 0", 1},
	}
	if got.Total != int64(len(want)) || len(got.Data) != len(want) {
		t.Fatalf("rows = %+v, want %+v", got, want)
	}
	for i, w := range want {
		r := got.Data[i]
		if r.CampaignName != w.campaign || r.ChecklistID != w.list || r.ChecklistName != w.checklist || r.ItemsLeft != w.left {
			t.Errorf("row %d = %+v, want %+v", i, r, w)
		}
	}
	if got.Data[0].CampaignID != camp {
		t.Errorf("first row campaign = %s, want %s", got.Data[0].CampaignID, camp)
	}
	// The summary counts the same rows.
	sum := h.summary(t, memberA)
	if sum.Queues["checklists"] != 4 || sum.Total != 4 {
		t.Errorf("summary = %+v, want checklists 4 and total 4", sum)
	}

	// Without the permission to record a result: no row and no count, as
	// without the campaign permission.
	for _, only := range []permission.Permission{permission.PentestCampaignsRead, permission.PentestFindingsWrite} {
		c := inboxCaller{"only " + only.String(), me, false, []string{only.String(), permission.FindingsRead.String()}}
		if got := h.checklists(t, c); got.Total != 0 || len(got.Data) != 0 {
			t.Errorf("%s = %+v, want empty", c.name, got)
		}
		if _, ok := h.summary(t, c).Queues["checklists"]; ok {
			t.Errorf("%s: summary names checklists", c.name)
		}
	}
	// An organization API key (no person) gets 400.
	if status, _, body := h.get(t, inboxCaller{"api key", shared.ID{}, false, assignedPerms}, "/api/v1/me/inbox/checklists"); status != http.StatusBadRequest {
		t.Errorf("API key = %d %s, want 400", status, body)
	}
}
