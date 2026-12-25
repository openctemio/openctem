package postgres

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// The reads of "Ready to close" look up one finding for each proposal, also
// while the table statistics are older than the data. Read from the plan, so a
// slow machine cannot fail it.
//
// Runs on a private database: statistics taken from empty tables, then 200
// proposals beside 1,000 open findings, with no automatic statistics.
func TestClosureProposals_OneFindingPerProposal_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "closureplan", "../../../migrations")
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const (
		tenant    = "a4444444-4444-4444-8444-444444444444"
		host      = "b4444444-4444-4444-8444-444444444444"
		proposals = 200
		open      = 1000
	)
	for _, table := range []string{"findings", "finding_closure_proposals", "assets"} {
		exec(`ALTER TABLE ` + table + ` SET (autovacuum_enabled = false)`)
		exec(`ANALYZE ` + table)
	}
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'c', 'closure-plan')`, tenant)
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'app.example.com', 'host')`, host, tenant)
	exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, last_seen_at)
		SELECT $1::uuid, $2::uuid, 'dast', 'nuclei', 'm', 'medium', 'fp-' || i, 'new', now() - interval '1 hour'
		FROM generate_series(1, $3::int) i`, tenant, host, open)
	exec(`INSERT INTO finding_closure_proposals (tenant_id, finding_id, method)
		SELECT tenant_id, id, 'covered_scan' FROM findings WHERE tenant_id = $1::uuid ORDER BY id LIMIT $2::int`, tenant, proposals)

	type node struct {
		Alias   string  `json:"Alias"`
		Loops   float64 `json:"Actual Loops"`
		Rows    float64 `json:"Actual Rows"`
		Removed float64 `json:"Rows Removed by Filter"`
		Plans   []node  `json:"Plans"`
	}
	var raw []byte
	if err := db.QueryRowContext(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) SELECT COUNT(*)`+proposalFromSQL+proposalEligibleSQL, tenant).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plan []struct {
		Plan node `json:"Plan"`
	}
	if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
		t.Fatalf("plan: %v", err)
	}
	var read float64
	var walk func(n node)
	walk = func(n node) {
		if n.Alias == "f" {
			read += n.Loops * (n.Rows + n.Removed)
		}
		for _, c := range n.Plans {
			walk(c)
		}
	}
	walk(plan[0].Plan)
	// One read of the whole table is fine too; every pair is 200,000.
	if read == 0 || read > open {
		t.Errorf("read %.0f findings for %d proposals: %s", read, proposals, raw)
	}

	n, err := NewFindingRepository(&DB{DB: db}).CountClosureProposals(ctx, mustID(t, tenant), nil)
	if err != nil || n != proposals {
		t.Errorf("count = %d, %v; want %d", n, err, proposals)
	}
}
