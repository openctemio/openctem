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
