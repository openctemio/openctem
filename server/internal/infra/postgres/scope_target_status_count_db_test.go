package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The numbers per status count what the list shows: an entry that belongs to a
// program counts unless that program is hidden from the caller.
func TestScopeTargets_CountByStatusCountsProgramEntries_DB(t *testing.T) {
	db := openScanDB(t)
	ctx := context.Background()
	tenant, other := seedScanTriggerTenant(ctx, t, db), seedScanTriggerTenant(ctx, t, db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	shown, hidden := shared.NewID().String(), shared.NewID().String()
	for _, p := range []string{shown, hidden} {
		exec(`INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256) VALUES ($1, $2, $3, repeat('a', 64))`, p, tenant.String(), "p-"+p)
	}
	entry := func(tn shared.ID, pattern, status string, program any) {
		exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern, status, program_id, authorization_source)
			VALUES ($1, 'domain', $2, $3, $4::uuid, CASE WHEN $4::uuid IS NULL THEN 'ownership' ELSE 'program' END)`, tn.String(), pattern, status, program)
	}
	entry(tenant, "own.example.com", "active", nil)
	entry(tenant, "shown.example.com", "active", shown)
	entry(tenant, "hidden.example.com", "active", hidden)
	entry(tenant, "off.example.com", "inactive", shown)
	entry(other, "other.example.org", "active", nil)

	repo := NewScopeTargetRepository(&DB{DB: db})
	id := tenant.String()
	for name, c := range map[string]struct {
		exclude          []string
		active, inactive int64
	}{
		"no hidden program":  {nil, 3, 1},
		"an empty list":      {[]string{}, 3, 1},
		"one hidden program": {[]string{hidden}, 2, 1},
	} {
		got, err := repo.CountByStatus(ctx, scope.TargetFilter{TenantID: &id, ExcludeProgramIDs: c.exclude})
		if err != nil || got[scope.StatusActive] != c.active || got[scope.StatusInactive] != c.inactive {
			t.Errorf("%s: %v (%v), want %d active and %d inactive", name, got, err, c.active, c.inactive)
		}
		list, err := repo.List(ctx, scope.TargetFilter{TenantID: &id, ExcludeProgramIDs: c.exclude}, pagination.New(1, 10))
		if err != nil || list.Total != c.active+c.inactive {
			t.Errorf("%s: the list has %d (%v), the numbers add up to %d", name, list.Total, err, c.active+c.inactive)
		}
	}

	// HasAny answers what the list's total does: another tenant's entries and
	// a hidden program's do not count.
	private, empty := seedScanTriggerTenant(ctx, t, db), seedScanTriggerTenant(ctx, t, db)
	secret := shared.NewID().String()
	exec(`INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256) VALUES ($1, $2, 'secret', repeat('a', 64))`, secret, private.String())
	entry(private, "secret.example.com", "inactive", secret)
	for name, c := range map[string]struct {
		tenant  shared.ID
		exclude []string
		want    bool
	}{
		"own entries":          {tenant, []string{hidden}, true},
		"an inactive entry":    {private, nil, true},
		"only a hidden one":    {private, []string{secret}, false},
		"none, others have it": {empty, nil, false},
	} {
		tid := c.tenant.String()
		got, err := repo.HasAny(ctx, scope.TargetFilter{TenantID: &tid, ExcludeProgramIDs: c.exclude})
		if err != nil || got != c.want {
			t.Errorf("HasAny %s: %v (%v), want %v", name, got, err, c.want)
		}
	}
	if _, err := repo.HasAny(ctx, scope.TargetFilter{}); err == nil {
		t.Error("HasAny without a tenant answered")
	}
}
