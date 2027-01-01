package server

// Campaign jobs across organizations: B's owner names A's campaign, job and
// finding. See xorg_stack_db_test.go for the contract.

import "testing"

func (h *xoStack) seedFixCampaign(tenant, creator string) string {
	id := h.uid()
	h.exec(`INSERT INTO remediation_campaigns (id, tenant_id, name, status, type, created_by) VALUES ($1, $2, $3, 'active', 'fix', $4)`,
		id, tenant, xoName("campaign"), creator)
	return id
}

// seedJobA gives A a fix campaign with one job and one linked finding, and
// returns their ids in that order.
func (h *xoStack) seedJobA() []string {
	campaign := h.seedFixCampaign(h.tenantA.String(), h.userA.String())
	job, finding := h.uid(), h.findingA()
	h.exec(`INSERT INTO campaign_work_items (id, tenant_id, remediation_campaign_id, title) VALUES ($1, $2, $3, $4)`,
		job, h.tenantA.String(), campaign, xoName("job"))
	h.exec(`INSERT INTO campaign_work_item_findings (tenant_id, work_item_id, finding_id) VALUES ($1, $2, $3)`,
		h.tenantA.String(), job, finding)
	return []string{campaign, job, finding}
}

func TestCrossOrg_CampaignJobs(t *testing.T) {
	job := func(h *xoStack) []string { return h.seedJobA()[:2] }
	campaign := func(h *xoStack) []string { return h.seedJobA()[:1] }
	const base = "/api/v1/campaigns/$1/work-items"
	cases := []xoCase{
		{name: "work summary", method: "GET", path: "/api/v1/campaigns/$1/work-summary", setup: campaign},
		{name: "job list", method: "GET", path: base, setup: campaign},
		{name: "job create", method: "POST", path: base, body: `{"items":[{"title":"xo job"}]}`, setup: campaign},
		{name: "job get", method: "GET", path: base + "/$2", setup: job},
		{name: "job update", method: "PATCH", path: base + "/$2", body: `{"version":1,"title":"xo renamed"}`, setup: job},
		{name: "job link finding", method: "POST", path: base + "/$2/findings", body: `{"finding_ids":["$3"]}`,
			setup: func(h *xoStack) []string { return append(h.seedJobA()[:2], h.findingA()) }},
		{name: "job unlink finding", method: "DELETE", path: base + "/$2/findings/$3",
			setup: func(h *xoStack) []string { return h.seedJobA() }},
	}
	for i := range cases {
		cases[i].area = "detail"
	}
	xoRunMatrix(t, cases)
}
