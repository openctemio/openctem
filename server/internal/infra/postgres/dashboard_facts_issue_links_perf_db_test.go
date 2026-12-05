package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// Recomputing an asset whose findings are linked as the same issue reads
// each finding of a group by its id (migration dashboard_dirty_queue_unstick).
// The earlier join on "primary OR member" scanned every finding of the
// tenant once per linked finding: about 1.5 s per asset at 13.5k findings,
// and the 30 s queue tick never finished a claim of 115 such assets. The
// budget below is far above the indexed cost (tens of milliseconds) and far
// below the scan's cost on this shape.
func TestDashboardFacts_RecomputeLinkedAssetIsIndexed_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	tenant := seedTestTenant(ctx, t, db)
	asset := seedOwnedAsset(ctx, t, db, tenant, nil)
	others := seedOwnedAsset(ctx, t, db, tenant, nil)

	// 20k findings on another asset make a scan of the tenant's findings
	// expensive; 400 findings on the asset, in same-issue groups of 20.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		SELECT $1::uuid, $2::uuid, 'dast', 'tool', 'perf filler ' || g, 'medium', 'perf-o-' || $2::text || '-' || g, 'new'
		FROM generate_series(1, 20000) g`, tenant.String(), others.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		SELECT $1::uuid, $2::uuid, 'dast', 'tool', 'perf ' || g, (ARRAY['high','medium','low'])[1 + g % 3],
		       'perf-a-' || $2::text || '-' || lpad(g::text, 5, '0'), 'new'
		FROM generate_series(0, 399) g`, tenant.String(), asset.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		WITH f AS (
		    SELECT id, row_number() OVER (ORDER BY fingerprint) - 1 AS n
		    FROM findings WHERE tenant_id = $1 AND asset_id = $2
		)
		INSERT INTO finding_issue_links (tenant_id, primary_id, member_id, rule)
		SELECT $1::uuid, p.id, m.id, 'dast_same_check'
		FROM f m JOIN f p ON p.n = m.n - m.n % 20
		WHERE m.n % 20 <> 0`, tenant.String(), asset.String()); err != nil {
		t.Fatal(err)
	}
	// ANALYZE skips a table the connection does not own, and the app role
	// owns nothing: the owner runs it. Run as the app role it was a silent
	// no-op, the planner kept the empty-table estimates of the moment before
	// the inserts and chose nested loops over 20k findings until autovacuum
	// happened to analyze, so the recompute hit its statement timeout
	// depending only on timing within the shard.
	owner := testdb.OpenMigrator(t)
	if _, err := owner.ExecContext(ctx, `ANALYZE findings; ANALYZE finding_issue_links`); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	if _, err := db.ExecContext(ctx, `SELECT dash_recompute_asset($1, $2)`, tenant.String(), asset.String()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("recomputing an asset with 380 linked findings took %s; the same-issue check is scanning findings", took)
	}

	// Each group of 20 is counted once only where its members are not
	// more severe than an earlier finding of the group; whatever the
	// split, the fact holds fewer findings than the asset has, and every
	// primary is counted.
	var counted int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(sum(finding_count), 0) FROM dash_asset_state WHERE tenant_id = $1 AND asset_id = $2`,
		tenant.String(), asset.String()).Scan(&counted); err != nil {
		t.Fatal(err)
	}
	if counted < 20 || counted >= 400 {
		t.Fatalf("counted %d of 400 linked findings, want the groups folded (20 <= n < 400)", counted)
	}
}
