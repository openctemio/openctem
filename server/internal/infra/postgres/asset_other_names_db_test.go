package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The other names of an asset: read for the asset, and with its addresses for
// the name.
func TestOtherNames_DB(t *testing.T) {
	db := openScanDB(t)
	ctx := context.Background()
	repo := NewAttributionRepository(&DB{DB: db})
	tenant, other := seedScanTriggerTenant(ctx, t, db), seedScanTriggerTenant(ctx, t, db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	add := func(tid shared.ID, name, props string) string {
		t.Helper()
		id := shared.NewID().String()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status, properties) VALUES ($1,$2,$3,'host','active',$4::jsonb)`, id, tid.String(), name, props)
		return id
	}
	for _, tid := range []shared.ID{tenant, other} {
		net := map[shared.ID]string{tenant: "203.0.113", other: "198.51.100"}[tid]
		id := add(tid, "New.Example.com.", fmt.Sprintf(`{"ip_addresses":["%s.1"],"hostname":"box.example.com","fqdn":"new.example.com"}`, net))
		exec(`INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source)
			VALUES ($1,$2,'renamed','name','https://Old.example.com:8443/a','x','scan'), ($1,$2,'status_changed','status','quiet.example.com','x','scan')`, tid.String(), id)
		exec(`INSERT INTO asset_aliases (tenant_id, alias_id, asset_id, alias_name, snapshot)
			VALUES ($1, gen_random_uuid(), $2, 'gone.example.com', '{"properties":{"hostname":"inner.example.com"}}')`, tid.String(), id)
	}
	gone := add(tenant, "deleted.example.com", `{"hostname":"box.example.com","ip_addresses":["203.0.113.9"]}`)
	exec(`UPDATE assets SET deleted_at = now() WHERE id = $1`, gone)
	add(tenant, "plain.example.com", `{"hostname":"plain.example.com"}`)

	got, err := repo.OtherNames(ctx, tenant, []string{"new.example.com", "plain.example.com", "deleted.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	var have []string
	for _, o := range got {
		have = append(have, fmt.Sprintf("%s %s %s", o.Asset, o.Name, o.Kind))
	}
	slices.Sort(have)
	if want := []string{
		"New.Example.com. box.example.com recorded",
		"New.Example.com. gone.example.com merged",
		"New.Example.com. https://Old.example.com:8443/a former",
		"New.Example.com. inner.example.com merged",
	}; !slices.Equal(have, want) {
		t.Errorf("other names:\n got %v\nwant %v", have, want)
	}

	for name, kind := range map[string]string{"old.example.com": "former", "gone.example.com": "merged", "inner.example.com": "merged", "box.example.com": "recorded", "quiet.example.com": ""} {
		for how, q := range map[string][2][]string{"exact": {{name}, nil}, "under": {nil, {"example.com"}}} {
			addrs, err := repo.RecordedAddresses(ctx, tenant, q[0], q[1])
			if err != nil {
				t.Fatal(err)
			}
			var hits []string
			for _, a := range addrs {
				if a.Name == name {
					hits = append(hits, a.Address+" "+string(a.Other))
				}
			}
			slices.Sort(hits)
			want := []string{"203.0.113.1 " + kind}
			if kind == "" {
				want = nil
			}
			if hits = slices.Compact(hits); !slices.Equal(hits, want) {
				t.Errorf("addresses of %s, %s: %v, want %v", name, how, hits, want)
			}
		}
	}
}

// The recorded names are read from idx_assets_recorded_name, whose predicate
// must stay the one of the query.
func TestOtherNames_IndexesFit_DB(t *testing.T) {
	db := openScanDB(t)
	ctx := context.Background()
	tenant := seedScanTriggerTenant(ctx, t, db)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	for index, q := range map[string]string{
		"idx_assets_recorded_name":        `SELECT id FROM assets WHERE tenant_id = $1 AND deleted_at IS NULL AND ` + recordedNameDiffers,
		"idx_asset_state_history_renamed": `SELECT old_value FROM asset_state_history WHERE tenant_id = $1 AND change_type = 'renamed'`,
	} {
		// The planner takes an index only when its predicate follows from the query.
		plan := planOf(ctx, t, tx, strings.ReplaceAll(q, "$1", "'"+tenant.String()+"'"))
		if !strings.Contains(plan, index) {
			t.Errorf("%s is not used:\n%s", index, plan)
		}
	}
}

func planOf(ctx context.Context, t *testing.T, tx *sql.Tx, q string) string {
	t.Helper()
	rows, err := tx.QueryContext(ctx, `EXPLAIN `+q)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return plan.String()
}
