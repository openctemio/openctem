package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A risk score of 0 reads "nothing found" only for an asset a scan reached:
// every trace a scan leaves counts, a passive look-up, a failed check, a
// finding a person wrote and another organization's scan do not.
func TestAssetLastScan_EveryTraceAndNothingElse(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewAssetLastScanRepository(&DB{DB: db})
	a, b := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	at := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Second)
	add := func(tenant shared.ID, typ, name string) shared.ID {
		t.Helper()
		id := shared.NewID()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, $4)`, id.String(), tenant.String(), name, typ)
		return id
	}
	finding := func(tenant, asset shared.ID, source string) {
		t.Helper()
		exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, last_seen_at)
			VALUES ($1, $2, $3, 't', 'm', 'low', $4, 'resolved', $5)`, tenant.String(), asset.String(), source, shared.NewID().String(), at)
	}
	coverage := func(asset shared.ID, capability, state string, success any) {
		t.Helper()
		exec(`INSERT INTO asset_coverage (tenant_id, asset_id, capability, state, last_attempt_at, last_success_at)
			VALUES ($1, $2, $3, $4, $5, $6)`, a.String(), asset.String(), capability, state, at, success)
	}
	fresh := func(asset shared.ID, class string) {
		t.Helper()
		exec(`INSERT INTO asset_attribute_freshness (tenant_id, asset_id, class, observed_at, source) VALUES ($1, $2, $3, $4, 't')`,
			a.String(), asset.String(), class, at)
	}
	runLog := func(tenant shared.ID, host string) {
		t.Helper()
		cmd := shared.NewID().String()
		exec(`INSERT INTO scan_run_logs (tenant_id, command_id, egress_via, completed_at) VALUES ($1, $2, 'direct', $3)`, tenant.String(), cmd, at)
		exec(`INSERT INTO scan_run_log_hosts (tenant_id, command_id, host, first_at, last_at) VALUES ($1, $2, $3, $4, $4)`,
			tenant.String(), cmd, host, at)
	}

	scanned := map[string]shared.ID{
		"finished check":  add(a, "subdomain", "a1.example.com"),
		"probe report":    add(a, "subdomain", "a2.example.com"),
		"run log":         add(a, "subdomain", "A3.example.com"),
		"scanner finding": add(a, "host", "a4"),
		"code scan":       add(a, "repository", "org/a5"),
	}
	coverage(scanned["finished check"], "scan.templates", "covered", at)
	fresh(scanned["probe report"], "http")
	runLog(a, "a3.example.com")
	finding(a, scanned["scanner finding"], "va")
	exec(`INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, branch, reports_count, created_at)
		VALUES ($1, $2, $3, 'gitlab', 'https://gitlab.example.com', 'org/a5', 'main', 1, $4)`,
		shared.NewID().String(), a.String(), scanned["code scan"].String(), at)

	never := map[string]shared.ID{
		"nothing":                     add(a, "subdomain", "n1.example.com"),
		"DNS check":                   add(a, "subdomain", "n2.example.com"),
		"failed check":                add(a, "subdomain", "n3.example.com"),
		"passive look-up":             add(a, "subdomain", "n4.example.com"),
		"pentest finding":             add(a, "host", "n5"),
		"another organization's scan": add(a, "subdomain", "n6.example.com"),
	}
	coverage(never["DNS check"], "dns.dangling", "covered", at)
	coverage(never["failed check"], "scan.templates", "failed", nil)
	fresh(never["passive look-up"], "dns")
	finding(a, never["pentest finding"], "pentest")
	runLog(b, "n6.example.com")
	foreign := add(b, "host", "b1")
	finding(b, foreign, "va")

	ids := []shared.ID{foreign}
	for _, m := range []map[string]shared.ID{scanned, never} {
		for _, id := range m {
			ids = append(ids, id)
		}
	}
	got, err := repo.LastScans(ctx, a, ids)
	if err != nil {
		t.Fatal(err)
	}
	for name, id := range scanned {
		if got[id] == nil || !got[id].Equal(at) {
			t.Errorf("%s: last scan %v, want %v", name, got[id], at)
		}
	}
	for name, id := range never {
		if when, known := got[id]; !known || when != nil {
			t.Errorf("%s: last scan %v (known %v), want never", name, when, known)
		}
	}
	if _, ok := got[foreign]; ok {
		t.Error("another organization's asset is answered")
	}

	// The group and the unit count what was never scanned, within the caller's
	// data scope only.
	group, unit := shared.NewID(), shared.NewID()
	exec(`INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1, $2, 'g')`, group.String(), a.String())
	exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, 'u')`, unit.String(), a.String())
	for _, m := range []map[string]shared.ID{scanned, never} {
		for _, id := range m {
			exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, group.String(), id.String())
			exec(`INSERT INTO business_unit_assets (id, tenant_id, business_unit_id, asset_id) VALUES ($1, $2, $3, $4)`,
				shared.NewID().String(), a.String(), unit.String(), id.String())
		}
	}
	for _, c := range []struct {
		name  string
		id    shared.ID
		count func(context.Context, shared.ID, *shared.DataScope, []shared.ID) (map[shared.ID]int, error)
	}{
		{"group", group, repo.NeverScannedInGroups},
		{"unit", unit, repo.NeverScannedInUnits},
	} {
		ids := []shared.ID{c.id}
		if m, err := c.count(ctx, a, nil, ids); err != nil || m[c.id] != len(never) {
			t.Errorf("%s: never scanned %v (%v), want %d", c.name, m, err, len(never))
		}
		if m, err := c.count(ctx, a, nil, nil); err != nil || len(m) != 1 || m[c.id] != len(never) {
			t.Errorf("%s: never scanned in all of them %v (%v), want %d", c.name, m, err, len(never))
		}
		for _, only := range [][]shared.ID{ids, nil} {
			if m, err := c.count(ctx, b, nil, only); err != nil || len(m) != 0 {
				t.Errorf("%s: another organization reads %v (%v)", c.name, m, err)
			}
		}
		if m, err := c.count(ctx, a, &shared.DataScope{TenantID: a, UserID: shared.NewID()}, ids); err != nil || len(m) != 0 {
			t.Errorf("%s: a member without scope counts %v (%v)", c.name, m, err)
		}
	}
}

func TestAnyScan(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewAssetLastScanRepository(&DB{DB: db})
	a, b := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	id := shared.NewID()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'h', 'host')`, []any{id.String(), a.String()}},
		{`INSERT INTO asset_attribute_freshness (tenant_id, asset_id, class, observed_at, source) VALUES ($1, $2, 'ports', now(), 't')`, []any{a.String(), id.String()}},
	} {
		if _, err := db.ExecContext(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	for tenant, want := range map[shared.ID]bool{a: true, b: false} {
		if got, err := repo.AnyScan(ctx, tenant); err != nil || got != want {
			t.Errorf("any scan = %v (%v), want %v", got, err, want)
		}
	}
}
