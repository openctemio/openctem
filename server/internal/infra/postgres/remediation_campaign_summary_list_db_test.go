package postgres

import (
	"context"
	"database/sql"
	"testing"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// A campaign's summary counts the tasks its task list shows the same
// reader: tasks + archived_tasks equals the list's total, and hidden_tasks
// the rest, for every kind of reader (no viewer, an administrator, a
// full-data member outside a pentest campaign, a member restricted by data
// scope who also owns a task). Skipped unless DATABASE_URL is set.
func TestCampaignSummary_MatchesTaskList_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping schema-level check")
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q)
		}
	}

	tenantID := shared.NewID()
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'cs-list', $2)`, tenantID.String(), "cslist-"+tenantID.String()[28:])
	defer func() { _, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, tenantID.String()) }()
	user := func() shared.ID {
		id := shared.NewID()
		exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'cslist')`, id.String(), id.String()+"@cslist.test")
		exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, id.String(), tenantID.String())
		t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id.String()) })
		return id
	}
	admin, outsider, restricted := user(), user(), user()

	assetIn, assetOut := seedAsset(ctx, t, db, tenantID), seedAsset(ctx, t, db, tenantID)
	exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		restricted.String(), tenantID.String(), assetIn.String())
	finding := func(asset shared.ID, source string) shared.ID {
		return seedFinding(ctx, t, db, tenantID, asset, source, "high", "new")
	}

	pentest := shared.NewID()
	exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'cslist')`, pentest.String(), tenantID.String())
	fPen := finding(assetIn, "pentest")
	exec(`UPDATE findings SET pentest_campaign_id = $2 WHERE id = $1`, fPen.String(), pentest.String())

	campaign := shared.NewID()
	exec(`INSERT INTO remediation_campaigns (id, tenant_id, name) VALUES ($1, $2, 'cslist')`, campaign.String(), tenantID.String())

	repo := NewRemediationTaskRepository(&DB{DB: db})
	mk := func(title string, members ...shared.ID) shared.ID {
		t.Helper()
		id := shared.NewID()
		rec := &remediation.NewTaskRecord{
			Task: remediation.Task{ID: id, TenantID: tenantID, Title: title},
			Action: remediation.Action{TenantID: tenantID, Key: remediation.ManualActionKey(id), Kind: remediation.ActionKindManual,
				Title: title, Origin: remediation.ActionOriginManual},
			Members: members, Source: remediation.JoinSourceManual,
		}
		if err := repo.CreateTask(ctx, rec); err != nil {
			t.Fatalf("create task: %v", err)
		}
		exec(`UPDATE remediation_tasks SET campaign_id = $2 WHERE id = $1`, id.String(), campaign.String())
		return id
	}
	mk("in scope", finding(assetIn, "external"))
	mk("out of scope", finding(assetOut, "external"))
	archived := mk("archived, in scope", finding(assetIn, "external"))
	exec(`UPDATE remediation_tasks SET state = 'archived', archived_at = now() WHERE id = $1`, archived.String())
	mk("pentest finding", fPen)
	// A canceled task is seen through the findings it held when canceled.
	canceled := mk("canceled, in scope", finding(assetIn, "external"))
	exec(`UPDATE remediation_tasks SET state = 'canceled', manual_state = 'canceled' WHERE id = $1`, canceled.String())
	exec(`UPDATE remediation_task_members SET left_at = now(), left_reason = 'canceled' WHERE task_id = $1`, canceled.String())
	// The restricted member owns a task whose finding is outside their scope.
	owned := mk("owned, out of scope", finding(assetOut, "external"))
	exec(`UPDATE remediation_tasks SET assignee_user_id = $2 WHERE id = $1`, owned.String(), restricted.String())
	const allTasks = 6

	campaigns := &RemediationCampaignRepository{db: &DB{DB: db}}
	as := func(id shared.ID, isAdmin bool) context.Context {
		return shared.WithFindingViewer(ctx, shared.FindingViewer{UserID: id, Admin: isAdmin})
	}
	cases := []struct {
		name     string
		ctx      context.Context
		scope    *shared.DataScope
		archived int
	}{
		{"no viewer", ctx, nil, 1},
		{"administrator", as(admin, true), nil, 1},
		{"full-data member outside the pentest campaign", as(outsider, false), nil, 1},
		{"restricted member", as(restricted, false), &shared.DataScope{TenantID: tenantID, UserID: restricted}, 1},
	}
	for _, c := range cases {
		f := remediation.TaskFilter{CampaignID: &campaign, Scope: c.scope}
		total, err := repo.CountTasks(c.ctx, tenantID, f)
		if err != nil {
			t.Fatalf("%s: count tasks: %v", c.name, err)
		}
		page, err := repo.ListTasks(c.ctx, tenantID, f, pagination.New(1, 50))
		if err != nil || page.Total != total || int64(len(page.Data)) != total {
			t.Fatalf("%s: list total %d, %d rows, count %d, %v", c.name, page.Total, len(page.Data), total, err)
		}
		sums, err := campaigns.Summaries(c.ctx, tenantID, []shared.ID{campaign}, c.scope)
		if err != nil {
			t.Fatalf("%s: summaries: %v", c.name, err)
		}
		s := sums[campaign]
		if got := int64(s.Tasks + s.ArchivedTasks); got != total {
			t.Errorf("%s: summary tasks %d + archived %d = %d, list total %d", c.name, s.Tasks, s.ArchivedTasks, got, total)
		}
		if got := int64(allTasks) - total; int64(s.HiddenTasks) != got {
			t.Errorf("%s: hidden_tasks %d, want %d", c.name, s.HiddenTasks, got)
		}
		if s.ArchivedTasks != c.archived {
			t.Errorf("%s: archived_tasks %d, want %d", c.name, s.ArchivedTasks, c.archived)
		}
	}

	// The restricted member's list is not every task: the case exercises a
	// real difference (out of scope, pentest), not an empty filter.
	restrictedTotal, err := repo.CountTasks(as(restricted, false), tenantID,
		remediation.TaskFilter{CampaignID: &campaign, Scope: &shared.DataScope{TenantID: tenantID, UserID: restricted}})
	if err != nil || restrictedTotal <= 0 || restrictedTotal >= allTasks {
		t.Fatalf("restricted member sees %d of %d tasks (%v); the seed does not test a narrowing", restrictedTotal, allTasks, err)
	}
}
