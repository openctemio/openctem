package integration

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/internal/testdb/sqlcount"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func seedStatusConnections(t *testing.T, db *sql.DB, n int) shared.ID {
	t.Helper()
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	tenant := shared.NewID()
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Status', $2)`, tenant.String(), "st-"+tenant.String())
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, tenant.String()) })
	asset, finding := shared.NewID(), shared.NewID()
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, 'a.example.com', 'domain', 'active')`, asset.String(), tenant.String())
	exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1::uuid, $2, $3, 'dast', 't', 'm', 'high', $1::text, 'confirmed')`, finding.String(), tenant.String(), asset.String())
	for i := range n {
		id := shared.NewID()
		exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, status, base_url, last_sync_at, config, metadata)
			VALUES ($1, $2, $3, 'ticketing', 'jira', 'connected', 'https://jira.example.com', now() - interval '1 hour',
			 '{"ticketing":{"project_key":"SEC"}}', '{"ticketing_health":{"finding":{"issue_type":"Bug","fields":["Severity"],"at":"2027-01-02T03:04:05Z"}}}')`,
			id.String(), tenant.String(), "jira-"+string(rune('a'+i)))
		exec(`INSERT INTO ticketing_sync_settings (tenant_id, integration_id, ticket_follows_finding) VALUES ($1, $2, true)`, tenant.String(), id.String())
		// The newest ticket the platform created counts; a later one that a
		// person linked does not prove the login.
		exec(`INSERT INTO ticket_links (tenant_id, integration_id, finding_id, external_key, project_key, url, source, created_at)
			VALUES ($1, $2, $3, 'SEC-1', 'SEC', 'https://jira.example.com/browse/SEC-1', 'platform', now() - interval '3 hours'),
			       ($1, $2, $3, 'SEC-2', 'SEC', 'https://jira.example.com/browse/SEC-2', 'platform', now() - interval '2 hours'),
			       ($1, $2, $3, 'SEC-3', 'SEC', 'https://jira.example.com/browse/SEC-3', 'person', now())`,
			tenant.String(), id.String(), finding.String())
		exec(`INSERT INTO ticket_create_holds (tenant_id, integration_id, finding_id, reason) VALUES ($1, $2, $3, 'create_failed')`,
			tenant.String(), id.String(), finding.String())
	}
	return tenant
}

// The state of every connection comes from one query, for one connection as
// for twenty, and only from the organization's own.
func TestTicketingStatus_OneQueryForAllConnections(t *testing.T) {
	dsn := testdb.URL()
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping ticketing status DB test")
	}
	counter := &sqlcount.Counter{}
	db, err := sqlcount.Open(dsn, counter)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	repo := postgres.NewConnectionStatusRepository(&postgres.DB{DB: db})
	ctx := context.Background()
	one, twenty := seedStatusConnections(t, db, 1), seedStatusConnections(t, db, 20)
	for tenant, n := range map[shared.ID]int{one: 1, twenty: 20} {
		before := counter.Snapshot().Statements
		got, err := repo.ListFacts(ctx, tenant, nil)
		if err != nil {
			t.Fatal(err)
		}
		if q := counter.Snapshot().Statements - before; q != 1 || len(got) != n {
			t.Errorf("%d connections: %d facts in %d queries, want one query", n, len(got), q)
		}
		f := got[0]
		if f.LastTicket == nil || f.LastTicket.Key != "SEC-2" || f.Waiting != 1 || !f.HasDefaultProject || !f.Switches.TicketFollowsFinding ||
			f.TestedAt == nil || time.Since(*f.TestedAt) < 50*time.Minute || len(f.Refusals) != 1 || f.Refusals[0].Fields[0] != "Severity" {
			t.Errorf("facts = %+v", f)
		}
	}
	other, err := repo.ListFacts(ctx, one, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := repo.ListFacts(ctx, twenty, &other[0].IntegrationID); err != nil || len(got) != 0 {
		t.Errorf("another organization's connection answered %+v (%v)", got, err)
	}
}

// integrations.status may be NULL. Such a connection is listed next to the
// others, as one that was not checked, and does not fail the whole list.
func TestTicketingStatus_ConnectionWithoutStatus(t *testing.T) {
	dsn := testdb.URL()
	if dsn == "" {
		t.Skip("DATABASE_URL not set; skipping ticketing status DB test")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	tenant := seedStatusConnections(t, db, 2)
	if _, err := db.ExecContext(ctx, `UPDATE integrations SET status = NULL WHERE tenant_id = $1 AND name = 'jira-b'`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	facts, err := postgres.NewConnectionStatusRepository(&postgres.DB{DB: db}).ListFacts(ctx, tenant, nil)
	if err != nil {
		t.Fatalf("one connection without a status fails the list: %v", err)
	}
	if len(facts) != 2 {
		t.Fatalf("%d connections, want both", len(facts))
	}
	good, unknown := jira.DescribeConnection(facts[0], time.Now()), jira.DescribeConnection(facts[1], time.Now())
	if good.Lines[0].Code != "proven" {
		t.Errorf("the good connection: login %+v, want proven", good.Lines[0])
	}
	if unknown.Lines[0].Code != "never" || unknown.State != jira.StateNeedsAttention || unknown.LoginProvenAt != nil || !unknown.CheckDue {
		t.Errorf("without a status: %s, login %+v, want not checked", unknown.State, unknown.Lines[0])
	}
}
