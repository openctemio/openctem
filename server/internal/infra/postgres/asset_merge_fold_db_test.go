package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func mergeInTx(t *testing.T, db *sql.DB, tenant, keep shared.ID, merged ...shared.ID) error {
	t.Helper()
	ids := make([]string, len(merged))
	for i, m := range merged {
		ids[i] = m.String()
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := mergeAssetReferences(context.Background(), tx, tenant.String(), shared.NewID().String(), keep.String(), ids); err != nil {
		_ = tx.Rollback()
		return err
	}
	if _, err := tx.ExecContext(context.Background(), `DELETE FROM assets WHERE tenant_id = $1 AND id = ANY($2::uuid[])`, tenant.String(), pq.Array(ids)); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	return tx.Commit()
}

func seedSource(t *testing.T, db *sql.DB, tenant, a shared.ID, attr, kind, name, value string) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), `INSERT INTO asset_attribute_sources (tenant_id, asset_id, attribute, source_kind, source_name, value, observed_at)
		VALUES ($1,$2,$3,$4,$5,$6, now() - interval '1 hour')`, tenant.String(), a.String(), attr, kind, name, value); err != nil {
		t.Fatalf("seed source: %v", err)
	}
}

// A merge keeps everything the second asset knew: tags, properties, per-source
// owner and criticality (a person's edit wins), relationships, findings, state
// history; its id keeps resolving to the survivor and the whole row is stored.
func TestAssetMerge_KeepsEverythingOfTheMergedAsset_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	tenant := seedTestTenant(ctx, t, db)
	keep := seedPracticeAsset(ctx, t, db, tenant, "host", false)
	merged := seedPracticeAsset(ctx, t, db, tenant, "host", false)
	other := seedPracticeAsset(ctx, t, db, tenant, "host", false)

	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	mustExec(`UPDATE assets SET tags = '{a,shared}', description = 'kept text', criticality = 'high', owner_ref = 'scanner-team',
		properties = '{"os":{"name":"linux","kernel":"6.1"},"ports":[22]}' WHERE id = $1`, keep.String())
	mustExec(`UPDATE assets SET tags = '{b,shared}', description = 'merged text', criticality = 'low', owner_ref = 'alice',
		properties = '{"os":{"name":"debian","arch":"x86"},"ports":[22,443],"rack":"r7"}', is_crown_jewel = true,
		first_seen = now() - interval '90 days' WHERE id = $1`, merged.String())
	seedSource(t, db, tenant, keep, "criticality", "scan", "scanner-a", "high")
	seedSource(t, db, tenant, merged, "criticality", "manual", "alice", "low") // a person's edit
	seedSource(t, db, tenant, merged, "owner_ref", "manual", "alice", "alice")
	seedSource(t, db, tenant, keep, "owner_ref", "scan", "scanner-a", "scanner-team")
	mustExec(`INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type)
		VALUES ($1,$2,$3,'depends_on')`, tenant.String(), merged.String(), other.String())
	mustExec(`INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source)
		VALUES ($1,$2,'status_changed','status','active','stale','scan')`, tenant.String(), merged.String())
	f := newPracticeFinding(t, tenant, merged, vulnerability.FindingSourceVA, "nessus", vulnerability.FindingTypeCompliance)
	f.SetFingerprint("merge-fold-" + merged.String())
	if err := NewFindingRepository(&DB{DB: db}).Create(ctx, f); err != nil {
		t.Fatal(err)
	}

	if err := mergeInTx(t, db, tenant, keep, merged); err != nil {
		t.Fatal(err)
	}

	var (
		tags, desc, crit, owner string
		crown, first            bool
		props                   []byte
	)
	if err := db.QueryRowContext(ctx, `SELECT array_to_string(tags, ','), description, criticality, COALESCE(owner_ref,''),
		is_crown_jewel, properties, first_seen < now() - interval '80 days' FROM assets WHERE tenant_id = $1 AND id = $2`,
		tenant.String(), keep.String()).Scan(&tags, &desc, &crit, &owner, &crown, &props, &first); err != nil {
		t.Fatal(err)
	}
	if tags != "a,b,shared" {
		t.Errorf("tags = %q, want the union", tags)
	}
	if desc != "kept text" {
		t.Errorf("description = %q", desc)
	}
	if crit != "low" || owner != "alice" {
		t.Errorf("person's edit must win: criticality=%s owner=%s", crit, owner)
	}
	if !crown || !first {
		t.Errorf("crown jewel %v, earliest first_seen %v", crown, first)
	}
	var p map[string]any
	_ = json.Unmarshal(props, &p)
	osm := p["os"].(map[string]any)
	if osm["name"] != "linux" || osm["arch"] != "x86" || osm["kernel"] != "6.1" || p["rack"] != "r7" || len(p["ports"].([]any)) != 2 {
		t.Errorf("properties not deep-merged: %s", props)
	}

	n := func(q string, args ...any) int { return countBatchRows(t, db, q, args...) }
	if c := n(`SELECT count(*) FROM asset_attribute_sources WHERE tenant_id = $1 AND asset_id = $2 AND attribute = 'criticality'`, tenant.String(), keep.String()); c != 2 {
		t.Errorf("criticality source records = %d, want 2", c)
	}
	if c := n(`SELECT count(*) FROM asset_relationships WHERE tenant_id = $1 AND source_asset_id = $2 AND target_asset_id = $3`, tenant.String(), keep.String(), other.String()); c != 1 {
		t.Errorf("relationship not moved: %d", c)
	}
	if c := n(`SELECT count(*) FROM findings WHERE tenant_id = $1 AND asset_id = $2`, tenant.String(), keep.String()); c != 1 {
		t.Errorf("finding not moved: %d", c)
	}
	if c := n(`SELECT count(*) FROM asset_state_history WHERE tenant_id = $1 AND asset_id = $2 AND metadata ->> 'merged_from_asset_id' = $3`, tenant.String(), keep.String(), merged.String()); c != 1 {
		t.Errorf("state history not carried over: %d", c)
	}

	var snap, conf []byte
	if err := db.QueryRowContext(ctx, `SELECT snapshot, conflicts FROM asset_aliases WHERE tenant_id = $1 AND alias_id = $2 AND asset_id = $3`,
		tenant.String(), merged.String(), keep.String()).Scan(&snap, &conf); err != nil {
		t.Fatalf("alias: %v", err)
	}
	if !strings.Contains(string(snap), "merged text") || !strings.Contains(string(snap), "attribute_sources") {
		t.Errorf("snapshot incomplete: %s", snap)
	}
	if !strings.Contains(string(conf), "merged text") || !strings.Contains(string(conf), "debian") {
		t.Errorf("conflicts must keep the other side's values: %s", conf)
	}

	repo := NewAssetRepository(&DB{DB: db})
	got, err := repo.GetByID(ctx, tenant, merged)
	if err != nil || got.ID() != keep {
		t.Fatalf("alias lookup = %v, %v", got, err)
	}
	otherTenant := seedTestTenant(ctx, t, db)
	if _, err := repo.GetByID(ctx, otherTenant, merged); err == nil {
		t.Fatal("another tenant resolved the alias")
	}
}

// A second merge chains: the first alias follows to the final survivor.
func TestAssetMerge_AliasChainsFollow_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	tenant := seedTestTenant(ctx, t, db)
	a := seedPracticeAsset(ctx, t, db, tenant, "host", false)
	b := seedPracticeAsset(ctx, t, db, tenant, "host", false)
	c := seedPracticeAsset(ctx, t, db, tenant, "host", false)
	if err := mergeInTx(t, db, tenant, b, c); err != nil {
		t.Fatal(err)
	}
	if err := mergeInTx(t, db, tenant, a, b); err != nil {
		t.Fatal(err)
	}
	for _, old := range []shared.ID{b, c} {
		if n := countBatchRows(t, db, `SELECT count(*) FROM asset_aliases WHERE tenant_id = $1 AND alias_id = $2 AND asset_id = $3`,
			tenant.String(), old.String(), a.String()); n != 1 {
			t.Fatalf("alias %s does not reach the survivor", old)
		}
	}
}

// A merge across tenants is refused and changes nothing.
func TestAssetMerge_CrossTenantRefused_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	tA := seedTestTenant(ctx, t, db)
	tB := seedTestTenant(ctx, t, db)
	keep := seedPracticeAsset(ctx, t, db, tA, "host", false)
	foreign := seedPracticeAsset(ctx, t, db, tB, "host", false)
	if err := mergeInTx(t, db, tA, keep, foreign); err == nil {
		t.Fatal("cross-tenant merge accepted")
	}
	if n := countBatchRows(t, db, `SELECT count(*) FROM asset_aliases WHERE alias_id = $1`, foreign.String()); n != 0 {
		t.Fatal("alias written for a foreign asset")
	}
	if n := countBatchRows(t, db, `SELECT count(*) FROM assets WHERE id = $1`, foreign.String()); n != 1 {
		t.Fatal("foreign asset touched")
	}
}
