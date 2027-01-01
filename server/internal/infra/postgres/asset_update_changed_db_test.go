package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
)

// A write of an asset stores only what it changed (docs/specs/asset-two-editors.md, R6).
func TestAssetUpdateStoresWhatChanged_DB(t *testing.T) {
	db := testdb.InZone(t, "UTC")
	ctx := context.Background()
	tenant := seedTestTenant(ctx, t, db)
	id := seedPublicAsset(ctx, t, db, tenant)
	repo := NewAssetRepository(&DB{DB: db})
	load := func(t *testing.T) *asset.Asset {
		t.Helper()
		a, err := repo.GetByID(ctx, tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	store := func(t *testing.T, a *asset.Asset) {
		t.Helper()
		if err := repo.Update(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	set := func(t *testing.T, x interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	}, stmt string) {
		t.Helper()
		if _, err := x.ExecContext(ctx, stmt+` WHERE tenant_id = $1 AND id = $2`, tenant.String(), id.String()); err != nil {
			t.Fatal(err)
		}
	}
	// What a scan, a rescore and an exposure check store.
	const scan = `UPDATE assets SET last_seen = '2031-05-06 07:08:09+00', risk_score = 71, exposure = 'public',
		exposure_changed_at = '2024-05-06 07:08:09+00', last_exposure_level = 'private', status = 'active',
		sync_error = 'refused', discovery_tool = 'probe', compliance_scope = '{pci}',
		properties = properties || '{"os": "Linux", "ports": [22, 443]}'`
	keptScan := func(t *testing.T) {
		t.Helper()
		var seen, changed time.Time
		var score int
		var exposure, last, syncErr, tool, scope, os, ports string
		if err := db.QueryRowContext(ctx, `SELECT last_seen, exposure_changed_at, risk_score, exposure, last_exposure_level, sync_error,
				discovery_tool, compliance_scope::text, COALESCE(properties->>'os', ''), COALESCE(properties->>'ports', '')
			FROM assets WHERE tenant_id = $1 AND id = $2`, tenant.String(), id.String()).
			Scan(&seen, &changed, &score, &exposure, &last, &syncErr, &tool, &scope, &os, &ports); err != nil {
			t.Fatal(err)
		}
		at := time.Date(2031, 5, 6, 7, 8, 9, 0, time.UTC)
		if !seen.Equal(at) || !changed.Equal(at.AddDate(-7, 0, 0)) || score != 71 || exposure != "public" || last != "private" ||
			syncErr != "refused" || tool != "probe" || scope != "{pci}" || os != "Linux" || ports != "[22, 443]" {
			t.Errorf("the scan's values are gone: seen %s, exposure %s since %s (before %s), score %d, %s, %s, %s, os %q, ports %s",
				seen, exposure, changed, last, score, syncErr, tool, scope, os, ports)
		}
	}
	reset := func(t *testing.T) {
		t.Helper()
		set(t, db, `UPDATE assets SET last_seen = '2030-01-01', risk_score = 5, exposure = 'unknown', exposure_changed_at = NULL,
			last_exposure_level = NULL, sync_error = NULL, discovery_tool = NULL, compliance_scope = '{}', description = 'before',
			tags = '{old}', properties = '{"rack": "A1", "site": "north"}'`)
	}

	t.Run("a scan lands between the read and the write", func(t *testing.T) {
		reset(t)
		mine := load(t)
		set(t, db, scan)
		mine.UpdateDescription("typed")
		store(t, mine)
		keptScan(t)
		if got := load(t).Description(); got != "typed" {
			t.Errorf("description %q", got)
		}
	})

	t.Run("at the same moment", func(t *testing.T) {
		reset(t)
		mine := load(t)
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		set(t, tx, scan)
		mine.UpdateDescription("typed")
		mine.SetProperty("owner_note", "call first")
		done := make(chan error, 1)
		go func() { done <- repo.Update(ctx, mine) }()
		// The write must be waiting for the row before the scan commits.
		waiting := false
		for i := 0; i < 200 && !waiting; i++ {
			time.Sleep(20 * time.Millisecond)
			if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
				WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%FOR NO KEY UPDATE%')`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
		}
		if !waiting {
			t.Fatal("the write never waited for the scan")
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		keptScan(t)
		got := load(t)
		if note, _ := got.GetProperty("owner_note"); got.Description() != "typed" || note != "call first" {
			t.Errorf("the person's values are gone: %q, %v", got.Description(), note)
		}
	})

	t.Run("two copies change two properties", func(t *testing.T) {
		reset(t)
		one, two := load(t), load(t)
		one.SetProperty("rack", "B2")
		one.SetProperty("floor", 3)
		without := two.Properties()
		delete(without, "site")
		two.SetProperties(without)
		store(t, one)
		store(t, two)
		p := load(t).Properties()
		if len(p) != 2 || p["rack"] != "B2" || p["floor"] != float64(3) {
			t.Errorf("properties %v, want rack B2 and floor 3 without site", p)
		}
	})

	t.Run("the score follows the change of the person", func(t *testing.T) {
		reset(t)
		mine := load(t)
		if err := mine.UpdateCriticality(asset.CriticalityCritical); err != nil {
			t.Fatal(err)
		}
		if err := mine.UpdateExposureWithTracking(asset.ExposurePublic); err != nil {
			t.Fatal(err)
		}
		mine.CalculateRiskScore()
		if mine.RiskScore() == 5 || mine.ExposureChangedAt() == nil {
			t.Fatalf("score %d, exposure changed %v: the test proves nothing", mine.RiskScore(), mine.ExposureChangedAt())
		}
		store(t, mine)
		got := load(t)
		if got.RiskScore() != mine.RiskScore() || got.ExposureChangedAt() == nil || got.LastExposureLevel() != asset.ExposureUnknown {
			t.Errorf("score %d, exposure changed %v from %s", got.RiskScore(), got.ExposureChangedAt(), got.LastExposureLevel())
		}
	})

	t.Run("a rename keeps its history, a second write of one copy starts from the first", func(t *testing.T) {
		reset(t)
		mine := load(t)
		before := mine.Name()
		if err := mine.UpdateName("renamed-" + before); err != nil {
			t.Fatal(err)
		}
		store(t, mine)
		set(t, db, `UPDATE assets SET description = 'someone else'`)
		mine.ChangeTags([]string{"new"}, []string{"old"})
		store(t, mine)
		got := load(t)
		if got.Name() != "renamed-"+before || got.Description() != "someone else" || len(got.Tags()) != 1 || got.Tags()[0] != "new" {
			t.Errorf("name %q, description %q, tags %v", got.Name(), got.Description(), got.Tags())
		}
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM asset_state_history WHERE tenant_id = $1 AND asset_id = $2 AND change_type = 'renamed' AND old_value = $3`,
			tenant.String(), id.String(), before).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("%d rename entries, want 1", n)
		}
	})
}
