package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/coverage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Discovery switched off on a scope entry: finding subdomains of its root is
// not planned any more, the other checks of the root are, and switching it on
// again plans it again. Requires DATABASE_URL.
func TestAssetCoverageReconcile_DiscoveryOff(t *testing.T) {
	db := openHopDB(t)
	repo := NewAssetCoverageRepository(&DB{DB: db})
	ctx := context.Background()
	h, other := newHopTenant(t, db, 0), newHopTenant(t, db, 0)
	hopExec(t, db, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, discovery) VALUES
		($1, 'domain', '*.off.example.com', 'active', false), ($1, 'domain', '*.on.example.com', 'active', true),
		($1, 'domain', '*.both.example.com', 'active', false), ($1, 'domain', 'both.example.com', 'active', true)`, h.tenant)
	// Another organization's switch says nothing about this one's.
	hopExec(t, db, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, discovery) VALUES ($1, 'domain', '*.off.example.com', 'active', true)`, other.tenant)
	root := func(name string) shared.ID {
		t.Helper()
		id := shared.NewID()
		hopExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, properties)
			VALUES ($1, $2, $3, 'domain', '{"dns_records":[{"type":"A","value":"198.51.100.7"}]}'::jsonb)`, id, h.tenant, name)
		return id
	}
	off, on, both := root("off.example.com"), root("on.example.com"), root("both.example.com")

	rules := coverage.RulesFor(asset.AssetTypeDomain, "")
	discovers := func(id shared.ID) (due, planned int) {
		t.Helper()
		if _, _, err := repo.Reconcile(ctx, h.tenant, rules); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, `SELECT
				count(*) FILTER (WHERE capability IN ('discover.subdomains', 'enumerate.subdomains') AND state = 'due'),
				count(*) FILTER (WHERE capability NOT IN ('discover.subdomains', 'enumerate.subdomains') AND state = 'due')
			FROM asset_coverage WHERE tenant_id = $1 AND asset_id = $2`, h.tenant.String(), id.String()).Scan(&due, &planned); err != nil {
			t.Fatal(err)
		}
		return due, planned
	}
	if due, rest := discovers(off); due != 0 || rest == 0 {
		t.Errorf("discovery off: %d discovery checks due and %d others, want none and some", due, rest)
	}
	for name, id := range map[string]shared.ID{"on": on, "one of two entries on": both} {
		if due, _ := discovers(id); due != 2 {
			t.Errorf("%s: %d discovery checks due, want 2", name, due)
		}
	}
	// An entry with an end date follows the same stored switch: on for one
	// added today, off for those an earlier upgrade switched off.
	hopExec(t, db, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, expires_at) VALUES ($1, 'domain', '*.trial.example.com', 'active', now() + interval '14 days')`, h.tenant)
	hopExec(t, db, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, expires_at, discovery) VALUES ($1, 'domain', '*.oldtrial.example.com', 'active', now() + interval '14 days', false)`, h.tenant)
	for name, want := range map[string]int{"trial.example.com": 2, "oldtrial.example.com": 0} {
		if due, rest := discovers(root(name)); due != want || rest == 0 {
			t.Errorf("%s: %d discovery checks due and %d others, want %d and some", name, due, rest, want)
		}
	}
	hopExec(t, db, `UPDATE scope_targets SET discovery = true WHERE tenant_id = $1 AND pattern = '*.off.example.com'`, h.tenant)
	if due, _ := discovers(off); due != 2 {
		t.Errorf("switched on again: %d discovery checks due, want 2", due)
	}
	hopExec(t, db, `UPDATE scope_targets SET discovery = false WHERE tenant_id = $1 AND pattern = '*.on.example.com'`, h.tenant)
	if due, _ := discovers(on); due != 0 {
		t.Errorf("switched off later: %d discovery checks still due", due)
	}
}
