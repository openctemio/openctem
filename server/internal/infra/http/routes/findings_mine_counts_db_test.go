package routes

// The views about the caller and their team are counted from the ids of their
// findings (docs/architecture/findings-work-views.md). Every way of being
// related is one of those reads, so each has a finding here.

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestFindingQuickViews_MineEqualTheirListsForEveryRelation(t *testing.T) {
	h := newGroupScopeHarness(t)
	tid, a := h.tenant.String(), h.assetA.String()
	me, mate := h.memberA.String(), h.memberStrict.String()
	owner := flCaller{"owner", h.owner, true}
	member := flCaller{"member", h.memberA, false}
	nothing := flCaller{"nothing", h.memberFree, false}
	keys := []string{"my_queue", "my_team", "my_due_soon", "my_accepted_expiring"}

	read := func(c flCaller, query string) map[string]int64 {
		t.Helper()
		qv, _, got := h.quickViewsLoose(t, c, "/api/v1/findings/quick-views?views="+strings.Join(keys, ",")+query)
		if !slices.Equal(got, keys) {
			t.Fatalf("%s views = %v, want %v", c.name, got, keys)
		}
		out := map[string]int64{}
		for _, v := range qv.Views {
			if v.Count == nil {
				t.Fatalf("%s %s has no count", c.name, v.Key)
			}
			if _, total, _ := h.listIDs(t, c, v.Params); *v.Count != total {
				t.Errorf("%s %s count = %d, GET /findings?%s total = %d", c.name, v.Key, *v.Count, v.Params, total)
			}
			if v.InformationalHidden != nil {
				_, total, _ := h.listIDs(t, c, strings.Replace(v.Params, "informational=false", "informational=true", 1))
				if *v.InformationalHidden != total {
					t.Errorf("%s %s hides %d, the list of them has %d", c.name, v.Key, *v.InformationalHidden, total)
				}
			}
			out[v.Key] = *v.Count
		}
		return out
	}
	before := map[string]map[string]int64{}
	for _, c := range []flCaller{owner, member, nothing} {
		before[c.name] = read(c, "")
	}

	add := func(asset, status, severity string, assignee any) string {
		id := shared.NewID().String()
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status,
				assigned_to, sla_deadline, acceptance_expires_at)
			VALUES ($1::uuid, $2, $3, 'sast', 'mine-tool', 'm', $4, $1::text, $5::text, $6,
				now() + interval '1 day', CASE WHEN $5::text = 'accepted' THEN now() + interval '10 days' END)`,
			id, tid, asset, severity, status, assignee)
		return id
	}
	group := func(name string, expires string, members ...string) string {
		g := shared.NewID().String()
		h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1::uuid, $2, $3::text, $3::text || '-' || left($1::text, 8))`, g, tid, name)
		for _, u := range members {
			h.exec(`INSERT INTO group_members (group_id, user_id, expires_at) VALUES ($1, $2, `+expires+`)`, g, u)
		}
		return g
	}
	// Mine by assignee, also on an asset the member does not own, and by
	// group; each with an informational one beside it.
	for _, sev := range []string{"high", "info"} {
		add(a, "confirmed", sev, me)
		add(h.assetB.String(), "confirmed", sev, me)
		add(h.assetB.String(), "new", sev, nil) // nobody's
		// By the asset the member owns (memberA owns assetA in the harness).
		add(a, "confirmed", sev, nil)
		// By a teammate.
		add(a, "in_progress", sev, mate)
	}
	add(a, "accepted", "high", me)
	team := group("mine-team", "NULL", me, mate)
	byGroup := add(h.assetB.String(), "confirmed", "high", nil)
	h.exec(`INSERT INTO finding_group_assignments (tenant_id, group_id, finding_id) VALUES ($1, $2, $3)`, tid, team, byGroup)
	// A membership that has ended gives no team finding.
	gone := group("mine-gone", "now() - interval '1 day'", me, nothing.user.String())
	ofGone := add(a, "confirmed", "high", nil)
	h.exec(`INSERT INTO finding_group_assignments (tenant_id, group_id, finding_id) VALUES ($1, $2, $3)`, tid, gone, ofGone)

	for _, c := range []flCaller{owner, member, nothing} {
		for _, query := range []string{"", "&count=capped"} {
			after := read(c, query)
			if c.name == "member" {
				for _, k := range keys {
					if after[k] <= before[c.name][k] {
						t.Errorf("member %s did not grow: %d", k, after[k])
					}
				}
			}
		}
	}

	// The probe that decides whether to read by id.
	repo := postgres.NewFindingRepository(&postgres.DB{DB: h.db})
	exceeds := func(relation string, user shared.ID, n int) bool {
		t.Helper()
		got, err := repo.RelatedFindingsExceed(context.Background(), relation, tid, user.String(), n)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, rel := range []string{"me", "my_team"} {
		if !exceeds(rel, h.memberA, 1) || exceeds(rel, h.memberA, 1000) {
			t.Errorf("%s: the member has more than 1 and fewer than 1000 related findings", rel)
		}
	}
	if exceeds("my_team", nothing.user, 0) {
		t.Errorf("a person with no running team membership has no team findings")
	}
}
