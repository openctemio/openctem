package controller

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The open block of the executive summary and of the assistant's tools, and
// the list each of its figures links to, count the same findings, for the
// organization, for a member of one asset and for another organization.
func TestOpenFigures_EqualTheListsTheyLinkTo(t *testing.T) {
	f := newInformationalFixture(t)
	ctx := context.Background()
	dash := postgres.NewDashboardRepository(f.db)
	findings := postgres.NewFindingRepository(&postgres.DB{DB: f.db})
	memberScope := &shared.DataScope{TenantID: f.tenant, UserID: f.member}

	leaf := func(field string, op filterspec.Op, v any) *filterspec.Node {
		return &filterspec.Node{Leaf: &filterspec.Leaf{Field: field, Op: op, Values: []any{v}}}
	}
	listed := func(t *testing.T, tenant shared.ID, scope *shared.DataScope, nodes ...*filterspec.Node) int {
		t.Helper()
		actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: f.member, IsAdmin: scope == nil, Scope: scope})
		if err != nil {
			t.Fatal(err)
		}
		w, err := filterspec.Compile(vulnerability.WithFindingDefaults(&filterspec.Spec{Root: &filterspec.Node{All: nodes}}),
			vulnerability.FindingFields, actor)
		if err != nil {
			t.Fatal(err)
		}
		page, err := findings.ListWhere(ctx, w, pagination.New(1, 100))
		if err != nil {
			t.Fatal(err)
		}
		return len(page.Data)
	}

	for _, tc := range []struct {
		name   string
		tenant shared.ID
		scope  *shared.DataScope
		want   vulnerability.OpenFigures
		p      [4]int // P0, P1, P2 open, and P3 or unclassified work
	}{
		{"organization", f.tenant, nil, vulnerability.OpenFigures{Work: 3, Informational: 3, Held: 2, NotSeenLately: 1,
			OutOfScope: 1, Overdue: 1, InformationalOverdue: 1}, [4]int{1, 1, 0, 1}},
		{"member of one asset", f.tenant, memberScope, vulnerability.OpenFigures{Work: 2, Informational: 1, Held: 2, NotSeenLately: 1,
			Overdue: 1}, [4]int{0, 1, 0, 1}},
		{"another organization", f.other, nil, vulnerability.OpenFigures{Work: 1, Informational: 1}, [4]int{0, 1, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.want.Rule = vulnerability.OpenRule
			s, err := dash.GetExecutiveSummary(ctx, tc.tenant, tc.scope, tc.scope, 30)
			if err != nil {
				t.Fatal(err)
			}
			block, err := dash.GetOpenFigures(ctx, tc.tenant, tc.scope, nil)
			if err != nil {
				t.Fatal(err)
			}
			stats, err := dash.GetAllStats(ctx, tc.tenant, tc.scope)
			if err != nil {
				t.Fatal(err)
			}
			if stats.Findings.Total != tc.want.Work+tc.want.Informational {
				t.Errorf("stats total = %d: it keeps its meaning", stats.Findings.Total)
			}
			for name, got := range map[string]*vulnerability.OpenFigures{"summary": s.Open, "tools": block, "stats": stats.Findings.Open} {
				if got == nil {
					t.Fatalf("%s: no open block", name)
				}
				g := *got
				g.CountedThisWaySince, g.Before = nil, nil
				if g != tc.want {
					t.Errorf("%s: %+v, want %+v", name, g, tc.want)
				}
			}
			// The old figure keeps its meaning, and the classes add up to the work.
			if s.FindingsTotal != tc.want.Work+tc.want.Informational {
				t.Errorf("findings_total = %d", s.FindingsTotal)
			}
			classes := [4]int{s.P0Open, s.P1Open, s.P2Open, s.P3Work}
			if classes != tc.p || classes[0]+classes[1]+classes[2]+classes[3] != tc.want.Work {
				t.Errorf("classes %v, want %v adding up to %d", classes, tc.p, tc.want.Work)
			}

			open := leaf("state", filterspec.OpEq, "open")
			notHeld := leaf("verification_state", filterspec.OpNotIn, "held")
			notCompliance := leaf("practice", filterspec.OpNotIn, "compliance")
			work := leaf("informational", filterspec.OpEq, false)
			for name, c := range map[string]struct {
				figure int
				nodes  []*filterspec.Node
			}{
				"work":          {tc.want.Work, []*filterspec.Node{open, notHeld, notCompliance, work}},
				"informational": {tc.want.Informational, []*filterspec.Node{open, notHeld, notCompliance, leaf("informational", filterspec.OpEq, true)}},
				"not seen lately": {tc.want.NotSeenLately, []*filterspec.Node{open, notHeld, notCompliance, work,
					leaf("observation", filterspec.OpIn, "stale")}},
				// A held finding stays in the list, whatever its severity.
				"held": {tc.want.Held, []*filterspec.Node{open, notCompliance, leaf("verification_state", filterspec.OpIn, "held")}},
			} {
				if n := listed(t, tc.tenant, tc.scope, c.nodes...); n != c.figure {
					t.Errorf("%s: the list has %d, the figure says %d", name, n, c.figure)
				}
			}
		})
	}

	t.Run("the figure before the change is said for 90 days, and only with informational findings", func(t *testing.T) {
		for _, tc := range []struct {
			age    string
			before bool
		}{{"1 day", true}, {"91 days", false}} {
			f.exec(`UPDATE dash_fact_status SET open_counted_since = now() - $2::interval WHERE tenant_id = $1`, f.tenant.String(), tc.age)
			o, err := dash.GetOpenFigures(ctx, f.tenant, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if o.CountedThisWaySince == nil || (o.Before != nil) != tc.before || (tc.before && o.Before.Total != 6) {
				t.Errorf("%s ago: since %v, before %+v", tc.age, o.CountedThisWaySince, o.Before)
			}
		}
		o, err := dash.GetOpenFigures(ctx, f.other, nil, nil)
		if err != nil || o.CountedThisWaySince != nil || o.Before != nil {
			t.Errorf("another organization: %+v, %v", o, err)
		}
	})
}

// The summary counts the informational findings a person lowered to info or
// none in the period: not one that was already informational, not one that
// is still work because of its class, not an older change, not another
// organization's.
func TestExecutiveSummary_LoweredToInformational(t *testing.T) {
	f := newInformationalFixture(t)
	ctx := context.Background()
	lower := func(tenant shared.ID, class, from, to, age string) {
		t.Helper()
		f.exec(`INSERT INTO finding_activities (tenant_id, finding_id, activity_type, changes, created_at)
			SELECT tenant_id, id, 'severity_changed', jsonb_build_object('old_severity', $3::text, 'new_severity', $4::text), now() - $5::interval
			FROM findings f WHERE tenant_id = $1 AND COALESCE(priority_class, '') = $2 AND status <> 'false_positive'
				AND NOT EXISTS (SELECT 1 FROM finding_activities a WHERE a.finding_id = f.id)
			ORDER BY severity, id LIMIT 1`, tenant.String(), class, from, to, age)
	}
	lower(f.tenant, "P3", "high", "info", "1 day") // counted
	lower(f.tenant, "", "info", "none", "1 day")   // was informational already
	lower(f.tenant, "P0", "high", "none", "1 day") // still work
	lower(f.tenant, "", "low", "info", "60 days")  // before the period
	lower(f.other, "", "high", "info", "1 day")    // another organization

	for tenant, want := range map[shared.ID]float64{f.tenant: 1, f.other: 1} {
		s, err := postgres.NewDashboardRepository(f.db).GetExecutiveSummary(ctx, tenant, nil, nil, 30)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]any{}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got["lowered_to_informational"] != want {
			t.Errorf("%s: lowered_to_informational = %v, want %v", tenant, got["lowered_to_informational"], want)
		}
	}
}
