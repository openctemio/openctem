package postgres

import (
	"context"
	"slices"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The preview of an exclusion of a name or a repository counts the assets that
// have the name besides their present one, apart from the ones it matches.
func TestExclusionPreview_OtherNames_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	add := func(tid shared.ID, name, typ, props string, former ...string) {
		t.Helper()
		id := shared.NewID().String()
		if _, err := db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, status, properties)
			VALUES ($1, $2, $3, $4, 'active', $5::jsonb)`, id, tid.String(), name, typ, props); err != nil {
			t.Fatal(err)
		}
		for _, f := range former {
			if _, err := db.ExecContext(ctx, `INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source)
				VALUES ($1, $2, 'renamed', 'name', $3, $4, 'manual')`, tid.String(), id, f, name); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(tenant, "new.pv.example.com", "host", `{}`, "old.pv.example.com", "OLD.pv.example.com.")
	add(tenant, "box.pv.example.com", "host", `{"hostname":"Old.pv.example.com."}`)
	add(tenant, "old.pv.example.com", "host", `{}`, "a.gone.pv.example.com")
	add(tenant, "b.gone.pv.example.com", "host", `{}`, "c.gone.pv.example.com")
	add(tenant, "github.com/acme/new", "repository", `{}`, "github.com/acme/old")
	add(other, "theirs.pv.example.org", "host", `{}`, "old.pv.example.com")

	cov := NewScopeCoverageRepository(&DB{DB: db})
	items := []scopeapp.BulkExclusionItem{
		{ExclusionType: "domain", Pattern: "old.pv.example.com"},
		{ExclusionType: "subdomain", Pattern: "*.gone.pv.example.com"},
		{ExclusionType: "repository", Pattern: "github.com/acme/old"},
		{ExclusionType: "domain", Pattern: "never.pv.example.com"},
		{ExclusionType: "ip_address", Pattern: "203.0.113.7"},
	}
	m, err := cov.ExclusionMatches(ctx, tenant, nil, items)
	if err != nil {
		t.Fatal(err)
	}
	for i, w := range []struct {
		matched int
		sample  []string
	}{
		{1, []string{"box.pv.example.com", "new.pv.example.com"}},
		{1, []string{"old.pv.example.com"}}, // b.gone is matched by its present name
		{0, []string{"github.com/acme/new"}},
		{0, nil},
		{0, nil},
	} {
		if m[i].Matched != w.matched || m[i].OtherNames != len(w.sample) || !slices.Equal(m[i].OtherNameSample, w.sample) {
			t.Errorf("%s: matched %d, other names %d %v, want %d and %v", items[i].Pattern, m[i].Matched, m[i].OtherNames, m[i].OtherNameSample, w.matched, w.sample)
		}
	}
	restricted := &shared.DataScope{TenantID: tenant, UserID: shared.NewID()}
	if m, err = cov.ExclusionMatches(ctx, tenant, restricted, items); err != nil || m[0].OtherNames != 0 || m[2].OtherNames != 0 {
		t.Errorf("a member without scope rows saw %+v (%v)", m, err)
	}
}
