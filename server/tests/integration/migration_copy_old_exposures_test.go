package integration

// Migration copy_old_exposures: a row left in the old table exposures gets an
// exposure event with everything it held, once, in its own organization. The
// copy outlives a merge of its asset, and the down migration takes back only
// what nobody touched.

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		if _, err := db.ExecContext(t.Context(), `INSERT INTO exposures (id, tenant_id, asset_id, title, description, category, severity, status,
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
		if err := db.QueryRowContext(t.Context(), `SELECT e.tenant_id, e.asset_id, e.severity, e.state, e.resolved_at,
				e.details->'record' = to_jsonb(x), e.first_seen_at = x.created_at AND e.last_seen_at = x.updated_at
			FROM exposure_events e JOIN exposures x ON e.fingerprint = 'exposures:' || x.id WHERE x.id = $1`, id).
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
		if err := db.QueryRowContext(t.Context(), q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT count(*) FROM exposure_events`); n != 5 {
		t.Errorf("%d events after two runs, want 5", n)
	}

	// The merge deletes the old row with its asset; the copy moves.
	var review string
	if err := db.QueryRowContext(t.Context(), `INSERT INTO asset_dedup_review (tenant_id, normalized_name, asset_type, keep_asset_id, keep_asset_name, merge_asset_ids, merge_asset_names, status)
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
	if n := count(`SELECT count(*) FROM exposure_events WHERE fingerprint IN ('exposures:' || $1::text, 'exposures:' || $2::text) AND asset_id = $3`, onKeep, onMerge, keep.String()); n != 2 {
		t.Errorf("%d of 2 copies on the kept asset after the merge", n)
	}

	// Down: a decision made on a copy, and the only record of a merged row, stay.
	if _, err := db.ExecContext(t.Context(), `UPDATE exposure_events SET state = 'false_positive' WHERE fingerprint = 'exposures:' || $1::text`, working); err != nil {
		t.Fatal(err)
	}
	testdb.Migrate(t, db, dir, v, v, true)
	for id, stays := range map[string]int{onKeep: 0, accepted: 0, ofB: 0, onMerge: 1, working: 1} {
		if n := count(`SELECT count(*) FROM exposure_events WHERE fingerprint = 'exposures:' || $1::text`, id); n != stays {
			t.Errorf("after down: %d copies of %s, want %d", n, id, stays)
		}
	}
}

// Every value the old table accepts is copied: the widest texts, each status
// with each severity, a missing source, and an id an exposure event already has.
func TestMigrationCopyOldExposures_EveryAllowedValueFits(t *testing.T) {
	const dir = "../../migrations"
	db := testdb.PrivateDatabase(t, "migcopyfit", dir)
	v := testdb.MigrationVersion(t, dir, "copy_old_exposures")
	tenant := createTestTenant(t, db, "copyexpfit")
	asset := createTestAsset(t, db, tenant, "fit-copyexp")

	title, source := strings.Repeat("ế", 500), strings.Repeat("ế", 100)
	statuses := map[string]string{"open": "active", "in_progress": "in_progress", "resolved": "resolved", "accepted": "accepted", "false_positive": "false_positive"}
	severities := map[string]string{"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info", "none": "info"}
	rows := 0
	for status := range statuses {
		for severity := range severities {
			if _, err := db.ExecContext(t.Context(), `INSERT INTO exposures (tenant_id, asset_id, title, description, category, severity, status, source, source_id)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, tenant.String(), asset.String(), title, strings.Repeat("d", 100000),
				strings.Repeat("c", 50), severity, status, source, strings.Repeat("s", 255)); err != nil {
				t.Fatal(err)
			}
			rows++
		}
	}
	// No source, an empty one, and nothing optional at all.
	for _, src := range []any{nil, ""} {
		if _, err := db.ExecContext(t.Context(), `INSERT INTO exposures (tenant_id, asset_id, title, category, severity, source, metadata)
			VALUES ($1, $2, 'bare', 'c', 'low', $3, NULL)`, tenant.String(), asset.String(), src); err != nil {
			t.Fatal(err)
		}
		rows++
	}
	taken := shared.NewID().String()
	if _, err := db.ExecContext(t.Context(), `INSERT INTO exposure_events (id, tenant_id, event_type, title, fingerprint, source) VALUES ($1, $2, 'port_open', 'a newer event', 'fp', 's')`,
		taken, tenant.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO exposures (id, tenant_id, asset_id, title, category, severity) VALUES ($1, $2, $3, 'same id', 'c', 'low')`,
		taken, tenant.String(), asset.String()); err != nil {
		t.Fatal(err)
	}
	rows++

	testdb.Migrate(t, db, dir, v, v, false)

	var copies, complete, texts int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*), count(*) FILTER (WHERE e.details->'record' = to_jsonb(x)),
			count(*) FILTER (WHERE e.title = x.title AND e.description IS NOT DISTINCT FROM x.description
				AND e.source = COALESCE(NULLIF(x.source, ''), 'exposures'))
		FROM exposures x JOIN exposure_events e ON e.tenant_id = x.tenant_id AND e.fingerprint = 'exposures:' || x.id`).
		Scan(&copies, &complete, &texts); err != nil {
		t.Fatal(err)
	}
	if copies != rows || complete != rows || texts != rows {
		t.Errorf("of %d old rows %d were copied, %d with the complete record, %d with title, text and source uncut", rows, copies, complete, texts)
	}
	for status, state := range statuses {
		for severity, want := range severities {
			var n int
			if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM exposure_events WHERE details->'record'->>'status' = $1 AND details->'record'->>'severity' = $2
				AND details->'record'->>'title' = $3 AND state = $4 AND severity = $5`, status, severity, title, state, want).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("%s/%s: %d copies with state %s and severity %s, want 1", status, severity, n, state, want)
			}
		}
	}
}

// An asset or an organization that is deleted while the copy runs does not
// stop the upgrade.
func TestMigrationCopyOldExposures_DeleteMeanwhile(t *testing.T) {
	const dir = "../../migrations"
	db := testdb.PrivateDatabase(t, "migcopydel", dir)
	files, err := filepath.Glob(filepath.Join(dir, "*_copy_old_exposures.up.sql"))
	if err != nil || len(files) != 1 {
		t.Fatalf("migration files: %v (%v)", files, err)
	}
	up, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, del string
		copies    int
	}{
		{"asset", `DELETE FROM assets WHERE id = $2 AND tenant_id = $1`, 1},
		{"organization", `WITH a AS (SELECT $2::uuid) DELETE FROM tenants WHERE id = $1`, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			tenant := createTestTenant(t, db, "copyexpdel"+c.name)
			asset := createTestAsset(t, db, tenant, "del-copyexp-"+c.name)
			if _, err := db.ExecContext(t.Context(), `INSERT INTO exposures (tenant_id, asset_id, title, category, severity) VALUES ($1, $2, 't', 'c', 'low')`,
				tenant.String(), asset.String()); err != nil {
				t.Fatal(err)
			}
			tx, err := db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.ExecContext(t.Context(), c.del, tenant.String(), asset.String()); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, err := db.ExecContext(t.Context(), string(up)); done <- err }()
			select {
			case err := <-done:
				t.Fatalf("the copy did not wait for the delete (%v)", err)
			case <-time.After(time.Second):
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatalf("the copy failed: %v", err)
			}
			var n int
			if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM exposure_events WHERE tenant_id = $1 AND asset_id IS NULL`, tenant.String()).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != c.copies {
				t.Errorf("%d copies without an asset, want %d", n, c.copies)
			}
		})
	}
}
