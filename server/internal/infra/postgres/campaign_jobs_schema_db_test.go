package postgres

// The tables of campaign jobs hold their own invariants: a job belongs to
// exactly one campaign of its own organization, and a campaign that holds
// jobs is not removed from under them.

import (
	"context"
	"database/sql"
	"testing"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestCampaignJobsSchema(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		testdb.Skipf(t, "DATABASE_URL not set; skipping campaign jobs schema test")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		testdb.Skipf(t, "cannot reach test DB: %v", err)
	}
	run := func(q string, args ...any) error {
		_, err := db.ExecContext(ctx, q, args...)
		return err
	}
	must := func(q string, args ...any) {
		t.Helper()
		if err := run(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	id := func() string { return shared.NewID().String() }
	// Rows stay: every run uses its own two organizations.
	tenantA, tenantB, test, fix := id(), id(), id(), id()
	for _, tid := range []string{tenantA, tenantB} {
		must(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'cjs', $2)`, tid, "cjs-"+tid)
	}
	must(`INSERT INTO pentest_campaigns (id, tenant_id, name, status, type) VALUES ($1, $2, 't', 'planning', 'pentest')`, test, tenantA)
	must(`INSERT INTO remediation_campaigns (id, tenant_id, name, status, type) VALUES ($1, $2, 'f', 'draft', 'fix')`, fix, tenantA)

	insert := func(tenant string, testID, fixID any, title, state string, result any) error {
		return run(`INSERT INTO campaign_work_items (id, tenant_id, pentest_campaign_id, remediation_campaign_id, title, state, result)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, id(), tenant, testID, fixID, title, state, result)
	}
	if err := insert(tenantA, test, nil, "ok", "open", nil); err != nil {
		t.Fatalf("a job of a Test campaign: %v", err)
	}
	if err := insert(tenantA, nil, fix, "ok", "done", nil); err != nil {
		t.Fatalf("a done job without a result (closed by a ticket): %v", err)
	}
	for label, err := range map[string]error{
		"no campaign":                   insert(tenantA, nil, nil, "x", "open", nil),
		"two campaigns":                 insert(tenantA, test, fix, "x", "open", nil),
		"another organization's Test":   insert(tenantB, test, nil, "x", "open", nil),
		"another organization's Fix":    insert(tenantB, nil, fix, "x", "open", nil),
		"empty title":                   insert(tenantA, test, nil, "", "open", nil),
		"unknown state":                 insert(tenantA, test, nil, "x", "closed", nil),
		"unknown result":                insert(tenantA, test, nil, "x", "done", "safe"),
		"a result on an unfinished job": insert(tenantA, test, nil, "x", "open", "full"),
		"removing a Test campaign":      run(`DELETE FROM pentest_campaigns WHERE id = $1`, test),
		"removing a Fix campaign":       run(`DELETE FROM remediation_campaigns WHERE id = $1`, fix),
	} {
		if err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
}
