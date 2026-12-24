package integration

// Migration copy_old_exposures: a row left in the old table exposures gets an
// exposure event with everything it held, once, in its own organization. The
// copy outlives a merge of its asset, and the down migration takes back only
// what nobody touched.

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestMigrationCopyOldExposures(t *testing.T) {
	const dir = "../../migrations"
	db := testdb.PrivateDatabase(t, "migcopyexp", dir)
	v := testdb.MigrationVersion(t, dir, "copy_old_exposures")
	ctx := context.Background()

	tenantA, tenantB := createTestTenant(t, db, "copyexpa"), createTestTenant(t, db, "copyexpb")
	keep, merge := createTestAsset(t, db, tenantA, "keep-copyexp"), createTestAsset(t, db, tenantA, "merge-copyexp")
	assetB := createTestAsset(t, db, tenantB, "other-copyexp")

	add := func(tenant, asset shared.ID, title, severity, status string) string {
		t.Helper()
		id := shared.NewID().String()
		if _, err := db.Exec(`INSERT INTO exposures (id, tenant_id, asset_id, title, description, category, severity, status,
				cvss_score, cve_id, source_id, remediation, due_date, metadata, created_at, updated_at)
			VALUES ($1, $2, $3, $4, 'text', 'network', $5, $6, 7.5, 'CVE-2099-0301', 'ticket-7', 'close the port', '2025-03-01',
				'{"port": 8443, "note": "kept"}', '2025-01-02', '2025-02-03')`,
			id, tenant.String(), asset.String(), title, severity, status); err != nil {
			t.Fatal(err)
		}
		return id
	}
	// Two rows alike on two assets that are merged later: both must stay.
	onKeep := add(tenantA, keep, "open port", "high", "open")
	onMerge := add(tenantA, merge, "open port", "high", "open")
	accepted := add(tenantA, keep, "old decision", "none", "accepted")
	working := add(tenantA, keep, "in work", "low", "in_progress")
	ofB := add(tenantB, assetB, "other organization", "medium", "resolved")

	testdb.Migrate(t, db, dir, v, v, false)
	testdb.Migrate(t, db, dir, v, v, false) // again: nothing twice

	for id, want := range map[string]struct {
		tenant, asset   shared.ID
		severity, state string
		closed          bool
	}{
		onKeep:   {tenantA, keep, "high", "active", false},
		onMerge:  {tenantA, merge, "high", "active", false},
		accepted: {tenantA, keep, "info", "accepted", true},
		working:  {tenantA, keep, "low", "in_progress", false},
		ofB:      {tenantB, assetB, "medium", "resolved", true},
	} {
		var tenant, asset, severity, state string
		var resolved sql.NullTime
		var complete, dates bool
		if err := db.QueryRow(`SELECT e.tenant_id, e.asset_id, e.severity, e.state, e.resolved_at,
				e.details->'record' = to_jsonb(x), e.first_seen_at = x.created_at AND e.last_seen_at = x.updated_at
			FROM exposure_events e JOIN exposures x ON x.id = e.id WHERE e.id = $1`, id).
			Scan(&tenant, &asset, &severity, &state, &resolved, &complete, &dates); err != nil {
			t.Fatalf("copy of %s: %v", id, err)
		}
		if tenant != want.tenant.String() || asset != want.asset.String() || severity != want.severity || state != want.state || resolved.Valid != want.closed {
			t.Errorf("copy of %s: tenant %s asset %s severity %s state %s closed %v, want %+v", id, tenant, asset, severity, state, resolved.Valid, want)
		}
		if !complete || !dates {
			t.Errorf("copy of %s: original record complete %v, dates kept %v", id, complete, dates)
		}
	}
	count := func(q string, args ...any) (n int) {
		t.Helper()
		if err := db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT count(*) FROM exposure_events`); n != 5 {
		t.Errorf("%d events after two runs, want 5", n)
	}

	// The merge deletes the old row with its asset; the copy moves.
	var review string
	if err := db.QueryRow(`INSERT INTO asset_dedup_review (tenant_id, normalized_name, asset_type, keep_asset_id, keep_asset_name, merge_asset_ids, merge_asset_names, status)
		VALUES ($1, 'copyexp', 'repository', $2, 'keep', ARRAY[$3]::uuid[], ARRAY['merge'], 'pending') RETURNING id`,
		tenantA.String(), keep.String(), merge.String()).Scan(&review); err != nil {
		t.Fatal(err)
	}
	if err := postgres.NewAssetDedupRepository(&postgres.DB{DB: db}).ApproveAndMerge(ctx, tenantA.String(), review, shared.NewID().String(), nil); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM exposures WHERE id = $1`, onMerge); n != 0 {
		t.Errorf("the old row of the merged asset is still there")
	}
	if n := count(`SELECT count(*) FROM exposure_events WHERE id = ANY(ARRAY[$1, $2]::uuid[]) AND asset_id = $3`, onKeep, onMerge, keep.String()); n != 2 {
		t.Errorf("%d of 2 copies on the kept asset after the merge", n)
	}

	// Down: a decision made on a copy, and the only record of a merged row, stay.
	if _, err := db.Exec(`UPDATE exposure_events SET state = 'false_positive' WHERE id = $1`, working); err != nil {
		t.Fatal(err)
	}
	testdb.Migrate(t, db, dir, v, v, true)
	for id, stays := range map[string]int{onKeep: 0, accepted: 0, ofB: 0, onMerge: 1, working: 1} {
		if n := count(`SELECT count(*) FROM exposure_events WHERE id = $1`, id); n != stays {
			t.Errorf("after down: %d copies of %s, want %d", n, id, stays)
		}
	}
}
