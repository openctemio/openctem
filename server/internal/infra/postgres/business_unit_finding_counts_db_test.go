package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/businessunit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The findings of a unit come from the dashboard facts of its assets, by the
// same rules as a live count, and are "not counted" where neither is possible.
func TestBusinessUnitFindingCounts_DB(t *testing.T) {
	f := newGroupFactsFixture(t)
	repo := NewBusinessUnitRepository(&DB{DB: f.db})
	bu := shared.NewID()
	f.exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, 'counts')`, bu.String(), f.tenant.String())
	f.exec(`UPDATE asset_groups SET business_unit_id = $2 WHERE id = $1`, f.group.String(), bu.String())
	// Also added directly: its findings still count once.
	if err := repo.AddAsset(f.ctx, f.tenant, bu, f.seen); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE findings SET severity = 'critical' WHERE asset_id = $1 AND source = 'pentest'`, f.seen.String())
	count := func(ctx context.Context, scope *shared.DataScope) (businessunit.FindingCounts, bool) {
		t.Helper()
		c, counted, err := repo.ScopedFindingCounts(ctx, f.tenant, []shared.ID{bu}, scope)
		if err != nil {
			t.Fatal(err)
		}
		return c[bu], counted
	}
	restricted := func(u shared.ID) *shared.DataScope { return &shared.DataScope{TenantID: f.tenant, UserID: u} }
	for _, path := range []string{"live", "facts"} {
		if path == "facts" {
			f.buildFacts()
		}
		for _, c := range []struct {
			name  string
			ctx   context.Context
			scope *shared.DataScope
			want  businessunit.FindingCounts
		}{
			{"administrator: everything but the held finding", f.as(f.member, true), nil, businessunit.FindingCounts{Open: 6, Critical: 1}},
			{"full access, not on the campaign team", f.as(f.outsider, false), nil, businessunit.FindingCounts{Open: 5}},
			{"limited, on the campaign team: own asset only", f.as(f.member, false), restricted(f.member), businessunit.FindingCounts{Open: 3, Critical: 1}},
			{"limited, not on the campaign team", f.as(f.outsider, false), restricted(f.outsider), businessunit.FindingCounts{Open: 2}},
		} {
			if got, counted := count(c.ctx, c.scope); !counted || got != c.want {
				t.Errorf("%s, %s: %+v (counted %v), want %+v", path, c.name, got, counted, c.want)
			}
		}
	}

	// Built facts are what is read: a new finding counts once they hold it.
	admin := f.as(f.member, true)
	f.finding(f.tenant, f.seen, "sast", "new")
	if got, _ := count(admin, nil); got.Open != 6 {
		t.Errorf("before the facts hold the new finding: %d, want 6", got.Open)
	}
	f.recountWaiting()
	if got, _ := count(admin, nil); got.Open != 7 {
		t.Errorf("after: %d, want 7", got.Open)
	}

	// Without facts a small organization is counted live, a larger one not at
	// all; with them its size does not matter.
	var findings int
	if err := f.db.QueryRowContext(f.ctx, `SELECT COUNT(*) FROM findings WHERE tenant_id = $1`, f.tenant.String()).Scan(&findings); err != nil {
		t.Fatal(err)
	}
	repo.maxLiveFindings = findings - 1
	if _, counted := count(admin, nil); !counted {
		t.Error("the facts are built, yet not counted")
	}
	f.exec(`DELETE FROM dash_fact_status WHERE tenant_id = $1`, f.tenant.String())
	if got, counted := count(admin, nil); counted {
		t.Errorf("no facts and one finding too many: counted %+v, want not counted", got)
	}
	repo.maxLiveFindings = findings
	if got, counted := count(admin, nil); !counted || got.Open != 7 {
		t.Errorf("no facts, at the limit: %+v (counted %v), want 7 counted live", got, counted)
	}
}
