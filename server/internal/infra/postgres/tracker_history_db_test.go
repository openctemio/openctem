package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A tracker entry is written once per finding with its timeline activity, and
// never onto another tenant's finding.
func TestTrackerHistoryImport_OncePerFindingAndTenantScoped_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	sqlDB, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	ctx := context.Background()
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	db := &DB{DB: sqlDB}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	tenant, other := shared.NewID(), shared.NewID()
	for _, tid := range []shared.ID{tenant, other} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'tracker history', $2)`, tid.String(), "th-"+tid.String()[24:])
	}
	t.Cleanup(func() {
		for _, tid := range []shared.ID{tenant, other} {
			_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tid.String())
		}
	})
	asset, finding := shared.NewID(), shared.NewID()
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`, asset.String(), tenant.String(), "th-"+asset.String()[24:])
	exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		VALUES ($1, $2, $3, 'sca', 'th', 'm', 'high', $4, 'new')`, finding.String(), tenant.String(), asset.String(), finding.String())

	repo := NewTrackerHistoryRepository(db)
	intg := shared.NewID()
	entry := func(tid shared.ID) appjira.TrackerHistoryEntry {
		act, err := vulnerability.NewFindingActivity(tid, finding, vulnerability.ActivityTrackerComment, nil,
			vulnerability.ActorTypeIntegration, map[string]any{"content": "hello", "provider": "jira"},
			vulnerability.SourceWebhook, nil)
		if err != nil {
			t.Fatal(err)
		}
		return appjira.TrackerHistoryEntry{TenantID: tid, FindingID: finding, IntegrationID: intg,
			Kind: appjira.TrackerHistoryComment, ExternalID: "c:1", IssueKey: "SEC-1", Activity: act}
	}

	if ok, err := repo.Import(ctx, entry(tenant)); err != nil || !ok {
		t.Fatalf("first import: %v %v", ok, err)
	}
	if ok, err := repo.Import(ctx, entry(tenant)); err != nil || ok {
		t.Fatalf("second import: %v %v, want skipped", ok, err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND finding_id = $2
		AND activity_type = 'tracker_comment'`, tenant.String(), finding.String()).Scan(&n); err != nil || n != 1 {
		t.Fatalf("activities = %d (%v), want 1", n, err)
	}
	// Another tenant cannot write onto this finding.
	if ok, err := repo.Import(ctx, entry(other)); err == nil || ok {
		t.Fatalf("cross-tenant import: %v %v, want refused", ok, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM finding_activities WHERE finding_id = $1`, finding.String()).Scan(&n); err != nil || n != 1 {
		t.Fatalf("activities after refused import = %d (%v), want 1", n, err)
	}

	// The one "edited" entry of a comment: a newer edit replaces its text in
	// place, an older one changes nothing, and no second entry appears.
	edit := func(at time.Time, body string) appjira.TrackerHistoryEntry {
		act, err := vulnerability.NewFindingActivity(tenant, finding, vulnerability.ActivityTrackerComment, nil,
			vulnerability.ActorTypeIntegration, map[string]any{"content": body, "provider": "jira"},
			vulnerability.SourceWebhook, nil)
		if err != nil {
			t.Fatal(err)
		}
		return appjira.TrackerHistoryEntry{TenantID: tenant, FindingID: finding, IntegrationID: intg,
			Kind: appjira.TrackerHistoryComment, ExternalID: "c:1@edit", IssueKey: "SEC-1", Activity: act,
			ReplaceNewer: true, SourceUpdatedAt: &at}
	}
	t0 := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	for i, step := range []struct {
		e    appjira.TrackerHistoryEntry
		want bool
	}{
		{edit(t0, "first edit"), true},
		{edit(t0.Add(time.Hour), "latest edit"), true},
		{edit(t0.Add(30*time.Minute), "late older edit"), false},
		{edit(t0.Add(time.Hour), "latest edit"), false},
	} {
		if ok, err := repo.Import(ctx, step.e); err != nil || ok != step.want {
			t.Fatalf("edit step %d: %v %v, want %v", i, ok, err, step.want)
		}
	}
	var content string
	if err := db.QueryRowContext(ctx, `SELECT count(*), max(changes->>'content') FROM finding_activities a
		JOIN tracker_history_imports k ON k.activity_id = a.id AND k.tenant_id = a.tenant_id
		WHERE k.tenant_id = $1 AND k.finding_id = $2 AND k.external_id = 'c:1@edit'`,
		tenant.String(), finding.String()).Scan(&n, &content); err != nil || n != 1 || content != "latest edit" {
		t.Fatalf("edited entries = %d %q (%v), want 1 \"latest edit\"", n, content, err)
	}
}
