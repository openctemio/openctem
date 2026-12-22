package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Ticket noise counts the tenant's own links to visible findings only: issues per owning team,
// findings per issue, issues out of step, and the outcomes of the findings
// behind an issue.
func TestTicketNoise_CountsTheTenantsLinks(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewDashboardWidgetRepository(&DB{DB: db})

	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	intg := func(tid shared.ID) shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, status, base_url) VALUES ($1, $2, 'j', 'ticketing', 'jira', 'connected', 'https://example.atlassian.net')`, id.String(), tid.String())
		return id
	}
	ji, oi := intg(tenant), intg(other)
	team := shared.NewID()
	exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Payments', $3)`, team.String(), tenant.String(), "tn-"+team.String())
	owned := seedOwnedAsset(ctx, t, db, tenant, nil)
	exec(`INSERT INTO asset_owners (asset_id, group_id, ownership_type) VALUES ($1, $2, 'primary')`, owned.String(), team.String())
	bare := seedOwnedAsset(ctx, t, db, tenant, nil)
	foreign := seedOwnedAsset(ctx, t, db, other, nil)

	finding := func(tid, asset shared.ID, status string, resolved, reopened *time.Time) shared.ID {
		id := seedGroupFinding(ctx, t, db, tid, asset, "CVE-2099-3001", "high", nil)
		exec(`UPDATE findings SET status = $2, resolved_at = $3, last_reopened_at = $4 WHERE id = $1`, id.String(), status, resolved, reopened)
		return id
	}
	link := func(tid, integration, f shared.ID, key, category string) {
		exec(`INSERT INTO ticket_links (tenant_id, integration_id, finding_id, external_key, url, source, external_status_category)
			VALUES ($1, $2, $3, $4::text, 'https://example.atlassian.net/browse/'||$4::text, 'platform', $5)`, tid.String(), integration.String(), f.String(), key, category)
	}
	now := time.Now().UTC()
	recent := now.Add(-24 * time.Hour)
	from := now.Add(-30 * 24 * time.Hour)

	// SEC-1 carries three findings of the team's asset; SEC-2 one with no team.
	open1 := finding(tenant, owned, "new", nil, nil)
	fixed := finding(tenant, owned, "resolved", &recent, nil)
	fp := finding(tenant, owned, "false_positive", &recent, nil)
	link(tenant, ji, open1, "SEC-1", "done")        // done issue, open finding
	link(tenant, ji, fixed, "SEC-1", "in_progress") // closed finding, open issue
	link(tenant, ji, fp, "SEC-1", "")
	back := finding(tenant, bare, "confirmed", &recent, &recent)
	link(tenant, ji, back, "SEC-2", "todo")
	// A finding on a program-only asset (a private bug-bounty program) is
	// hidden from dashboards: its issue, state and close never count.
	hiddenAsset := seedOwnedAsset(ctx, t, db, tenant, nil)
	exec(`UPDATE assets SET program_only = true WHERE id = $1`, hiddenAsset.String())
	hidden := finding(tenant, hiddenAsset, "false_positive", &recent, nil)
	link(tenant, ji, hidden, "SEC-9", "in_progress")
	// Another tenant's links never count.
	of := finding(other, foreign, "resolved", &recent, nil)
	link(other, oi, of, "SEC-1", "in_progress")

	teams, err := repo.TicketsByTeam(ctx, dashboard.ReadScope{TenantID: tenant}, from)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, r := range teams {
		k := "none"
		if r.GroupID != nil {
			k = r.Name
		}
		got[k] = r.Tickets
	}
	if len(got) != 2 || got["Payments"] != 1 || got["none"] != 1 {
		t.Errorf("tickets by team = %v", got)
	}

	c, err := repo.TicketNoise(ctx, dashboard.ReadScope{TenantID: tenant}, from)
	if err != nil {
		t.Fatal(err)
	}
	if c.Tickets != 2 || c.Findings1 != 1 || c.Findings2to4 != 1 || c.Findings5Plus != 0 {
		t.Errorf("sizes %+v", c)
	}
	if c.ClosedFindingOpenIssue != 1 || c.DoneIssueOpenFinding != 1 {
		t.Errorf("out of step %+v", c)
	}
	// fixed, fp and the reopened one; one came back, one false positive.
	if c.Closed != 3 || c.Reopened != 1 || c.FalsePositive != 1 || c.Duplicate != 0 {
		t.Errorf("outcomes %+v", c)
	}
	// Issues made before the window are not counted as made in it.
	c, err = repo.TicketNoise(ctx, dashboard.ReadScope{TenantID: tenant}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if c.Tickets != 0 || c.ClosedFindingOpenIssue != 1 {
		t.Errorf("after the window %+v", c)
	}
}

// Findings per ticket counts only the findings the reader may see: a task
// issue its visible current members, a finding issue its visible links. A
// finding on a program-only asset, or a pentest finding of a campaign the
// reader is not on, adds nothing; an issue left with none is not counted.
func TestTicketNoise_SizeCountsVisibleFindingsOnly(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewDashboardWidgetRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	ji := shared.NewID()
	exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, status, base_url) VALUES ($1, $2, 'j', 'ticketing', 'jira', 'connected', 'https://example.atlassian.net')`, ji.String(), tenant.String())
	asset := seedOwnedAsset(ctx, t, db, tenant, nil)
	programOnly := seedOwnedAsset(ctx, t, db, tenant, nil)
	exec(`UPDATE assets SET program_only = true WHERE id = $1`, programOnly.String())
	camp := shared.NewID()
	exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'noise')`, camp.String(), tenant.String())
	// A reader on no campaign (the rule needs no user row).
	outsider := shared.NewID()

	finding := func(a shared.ID) shared.ID {
		return seedGroupFinding(ctx, t, db, tenant, a, "CVE-2099-3002", "high", nil)
	}
	pentest := func() shared.ID {
		id := finding(asset)
		exec(`UPDATE findings SET source = 'pentest', pentest_campaign_id = $2 WHERE id = $1`, id.String(), camp.String())
		return id
	}
	task := func(key string, members ...shared.ID) {
		id := shared.NewID()
		exec(`INSERT INTO remediation_actions (id, tenant_id, action_key, kind, title, origin) VALUES ($1, $2, $3, 'manual', 'noise', 'manual')`, id.String(), tenant.String(), "manual:"+key)
		exec(`INSERT INTO remediation_tasks (id, tenant_id, action_id, title) VALUES ($1, $2, $1, 'noise')`, id.String(), tenant.String())
		for _, f := range members {
			exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source) VALUES ($1, $2, $3, 'primary', 'manual')`, tenant.String(), id.String(), f.String())
		}
		exec(`INSERT INTO ticket_links (tenant_id, integration_id, task_id, external_key, url, source) VALUES ($1, $2, $3, $4::text, 'https://example.atlassian.net/browse/'||$4::text, 'platform')`,
			tenant.String(), ji.String(), id.String(), key)
	}
	link := func(key string, f shared.ID) {
		exec(`INSERT INTO ticket_links (tenant_id, integration_id, finding_id, external_key, url, source) VALUES ($1, $2, $3, $4::text, 'https://example.atlassian.net/browse/'||$4::text, 'platform')`,
			tenant.String(), ji.String(), f.String(), key)
	}
	task("T-1", finding(asset), finding(programOnly)) // one visible member
	task("T-2", finding(asset), pentest())            // two, or one without the campaign
	task("T-3", finding(programOnly))                 // nothing visible: no issue
	link("F-1", finding(asset))
	link("F-1", finding(programOnly)) // one visible link

	from := time.Now().Add(-time.Hour)
	c, err := repo.TicketNoise(ctx, dashboard.ReadScope{TenantID: tenant}, from)
	if err != nil {
		t.Fatal(err)
	}
	if c.Tickets != 3 || c.Findings1 != 2 || c.Findings2to4 != 1 || c.Findings5Plus != 0 {
		t.Errorf("organization sizes %+v, want 3 issues: T-1 and F-1 of 1, T-2 of 2", c)
	}
	teams, err := repo.TicketsByTeam(ctx, dashboard.ReadScope{TenantID: tenant}, from)
	if err != nil {
		t.Fatal(err)
	}
	if len(teams) != 1 || teams[0].Tickets != 3 {
		t.Errorf("tickets by team %+v, want the same 3 issues", teams)
	}
	c, err = repo.TicketNoise(ctx, dashboard.ReadScope{TenantID: tenant, CampaignViewer: &outsider}, from)
	if err != nil {
		t.Fatal(err)
	}
	if c.Tickets != 3 || c.Findings1 != 3 || c.Findings2to4 != 0 {
		t.Errorf("sizes for a reader outside the campaign %+v, want every issue of 1", c)
	}
}
