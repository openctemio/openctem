package routes

// A business unit holds the assets added to it and those of the asset groups
// linked to it (business_unit_members). Who sees a unit, and who may change it,
// follows both.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/asset"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/businessunit"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

type unitFixture struct {
	*dsHarness
	// parent > viaA (group of asset A), viaB (group of asset B), other
	// (nothing). Every link is through a group; no unit has a direct asset.
	parent, viaA, viaB, other shared.ID
	groupA, groupB            shared.ID
}

func newUnitFixture(t *testing.T) *unitFixture {
	h := newDSHarness(t)
	f := &unitFixture{dsHarness: h, parent: shared.NewID(), viaA: shared.NewID(), viaB: shared.NewID(), other: shared.NewID(),
		groupA: shared.NewID(), groupB: shared.NewID()}
	ten := h.tenant.String()
	h.exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, 'grp-parent')`, f.parent.String(), ten)
	h.exec(`INSERT INTO business_units (id, tenant_id, name, parent_id) VALUES ($1, $4, 'grp-viaA', $3), ($2, $4, 'grp-viaB', $3)`,
		f.viaA.String(), f.viaB.String(), f.parent.String(), ten)
	h.exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, 'grp-other')`, f.other.String(), ten)
	h.exec(`INSERT INTO asset_groups (id, tenant_id, name, business_unit_id) VALUES ($1, $5, 'unit-group-A', $3), ($2, $5, 'unit-group-B', $4)`,
		f.groupA.String(), f.groupB.String(), f.viaA.String(), f.viaB.String(), ten)
	h.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2), ($3, $4)`,
		f.groupA.String(), h.assetA.String(), f.groupB.String(), h.assetB.String())

	f.serve(postgres.NewBusinessUnitRepository(&postgres.DB{DB: h.db}))
	return f
}

// serve starts the server the fixture's requests go to, with the units in repo.
func (f *unitFixture) serve(repo businessunit.Repository) {
	h, t := f.dsHarness, f.t
	db := &postgres.DB{DB: h.db}
	svc := asset.NewBusinessUnitService(repo, postgres.NewAssetRepository(db), logger.NewNop())
	svc.SetDataScope(h.enforcer)
	svc.SetNeverScanned(postgres.NewAssetLastScanRepository(db))
	router := infrahttp.NewChiRouter()
	groups := asset.NewAssetGroupService(postgres.NewAssetGroupRepository(db), logger.NewNop())
	groups.SetDataScope(h.enforcer)
	groups.SetRuleStore(postgres.NewAssetGroupRepository(db), postgres.NewAssetRepository(db))
	registerAssetGroupRoutes(router, handler.NewAssetGroupHandler(groups, validator.New(), logger.NewNop()), Middleware(h.dsAuth), nil)
	registerBusinessUnitRoutes(router, handler.NewBusinessUnitHandler(svc, logger.NewNop()), Middleware(h.dsAuth), nil, passthrough)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)
	h.srv = srv
}

func (f *unitFixture) wantUnits(who string, user shared.ID, admin bool, want ...string) {
	f.t.Helper()
	status, body := f.do(user, admin, http.MethodGet, "/api/v1/business-units?per_page=100", nil)
	if status != http.StatusOK {
		f.t.Fatalf("%s: list units = %d (%.200s)", who, status, body)
	}
	for _, name := range []string{"grp-parent", "grp-viaA", "grp-viaB", "grp-other", "grp-foreign"} {
		has, should := strings.Contains(body, `"`+name+`"`), false
		for _, w := range want {
			should = should || w == name
		}
		if has != should {
			f.t.Errorf("%s: unit %s in the list = %v, want %v", who, name, has, should)
		}
	}
}

func TestBusinessUnitVisibleThroughGroup(t *testing.T) {
	f := newUnitFixture(t)
	// A unit of another organization is never listed nor found by id.
	foreign, foreignUnit := shared.NewID(), shared.NewID()
	f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, foreign.String(), "ds-"+foreign.String())
	t.Cleanup(func() { _, _ = f.db.Exec(`DELETE FROM tenants WHERE id = $1`, foreign.String()) }) //nolint:noctx // cleanup
	f.exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, 'grp-foreign')`, foreignUnit.String(), foreign.String())
	f.exec(`INSERT INTO asset_groups (id, tenant_id, name, business_unit_id) VALUES ($1, $2, 'foreign', $3)`, shared.NewID().String(), foreign.String(), foreignUnit.String())

	f.wantUnits("the unit of their asset and the one above it", f.memberA, false, "grp-parent", "grp-viaA")
	f.wantUnits("a member with no asset", f.memberStrict, false)
	f.wantUnits("an administrator", f.owner, true, "grp-parent", "grp-viaA", "grp-viaB", "grp-other")
	for id, want := range map[shared.ID]int{f.viaA: 200, f.parent: 200, f.viaB: 404, f.other: 404, foreignUnit: 404} {
		if status, body := f.do(f.memberA, false, http.MethodGet, "/api/v1/business-units/"+id.String(), nil); status != want {
			t.Errorf("GET %s = %d (%.200s), want %d", id, status, body, want)
		}
	}

	// The view is live: the asset leaves the group, the unit goes with it.
	f.exec(`DELETE FROM asset_group_members WHERE asset_group_id = $1 AND asset_id = $2`, f.groupA.String(), f.assetA.String())
	f.wantUnits("after the asset left the group", f.memberA, false)
	f.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, f.groupA.String(), f.assetA.String())
	f.wantUnits("after it came back", f.memberA, false, "grp-parent", "grp-viaA")
	f.exec(`UPDATE assets SET deleted_at = now() WHERE id = $1`, f.assetA.String())
	f.wantUnits("after the asset was deleted", f.memberA, false)
}

// The figures of a unit count its group members, and for a limited person
// only the assets they may see.
func TestBusinessUnitFiguresCountGroupMembers(t *testing.T) {
	f := newUnitFixture(t)
	f.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, f.groupA.String(), f.assetB.String())
	assets := func(user shared.ID, admin bool, path string) (n int) {
		t.Helper()
		status, body := f.do(user, admin, http.MethodGet, path, nil)
		var one struct {
			ID     string `json:"id"`
			Assets int    `json:"asset_count"`
			Data   []struct {
				ID     string `json:"id"`
				Assets int    `json:"asset_count"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &one); err != nil || status != http.StatusOK {
			t.Fatalf("GET %s = %d (%.200s) %v", path, status, body, err)
		}
		if one.ID == f.viaA.String() {
			return one.Assets
		}
		for _, u := range one.Data {
			if u.ID == f.viaA.String() {
				return u.Assets
			}
		}
		t.Fatalf("GET %s has no unit: %.300s", path, body)
		return 0
	}
	for _, path := range []string{"/api/v1/business-units?per_page=100", "/api/v1/business-units/" + f.viaA.String()} {
		if n := assets(f.owner, true, path); n != 2 {
			t.Errorf("%s: an administrator counts %d assets, want 2", path, n)
		}
		if n := assets(f.memberA, false, path); n != 1 {
			t.Errorf("%s: a limited person counts %d assets, want their own 1", path, n)
		}
	}
}

// brokenCounts cannot read the finding counts, or takes too long to.
type brokenCounts struct {
	*postgres.BusinessUnitRepository
	hang bool
}

func (b brokenCounts) ScopedFindingCounts(ctx context.Context, _ shared.ID, _ []shared.ID, _ *shared.DataScope) (map[shared.ID]businessunit.FindingCounts, bool, error) {
	if b.hang {
		<-ctx.Done()
		return nil, false, ctx.Err()
	}
	return nil, false, errors.New("no counts")
}

// Names, owners and asset figures arrive whatever happens to the finding
// counts, a count nobody made is null and never 0, and a list for names only
// asks for no figure.
func TestBusinessUnitList_FiguresNeverBlockTheNames(t *testing.T) {
	f := newUnitFixture(t)
	f.exec(`UPDATE business_units SET owner_name = 'Pat Example', owner_email = 'pat@example.com' WHERE id = $1`, f.viaA.String())
	get := func(user shared.ID, admin bool, query string) map[string]map[string]any {
		t.Helper()
		status, body := f.do(user, admin, http.MethodGet, "/api/v1/business-units?per_page=100"+query, nil)
		var out struct {
			Data []map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil || status != http.StatusOK {
			t.Fatalf("list %q = %d (%.200s) %v", query, status, body, err)
		}
		units := map[string]map[string]any{}
		for _, u := range out.Data {
			units[u["id"].(string)] = u
		}
		return units
	}
	want := func(what string, unit map[string]any, assets, findings any) {
		t.Helper()
		if unit["owner_name"] != "Pat Example" && unit["name"] == "grp-viaA" {
			t.Errorf("%s: no owner in %v", what, unit)
		}
		for key, v := range map[string]any{"asset_count": assets, "finding_count": findings, "critical_finding_count": findings} {
			if got, sent := unit[key]; !sent || got != v {
				t.Errorf("%s: %s = %v (sent %v), want %v", what, key, got, sent, v)
			}
		}
	}
	units := get(f.owner, true, "")
	want("counted", units[f.other.String()], 0.0, 0.0)
	if n, ok := units[f.viaA.String()]["finding_count"].(float64); !ok {
		t.Errorf("the findings of a small organization are not counted: %v", n)
	}

	names := get(f.memberA, false, "&figures=none")
	want("names only", names[f.viaA.String()], nil, nil)
	if names[f.viaA.String()]["avg_risk_score"] != nil || names[f.viaA.String()]["owner_email"] != nil {
		t.Errorf("a limited person's list of names has a figure or an e-mail address: %v", names[f.viaA.String()])
	}
	if len(names) != 2 {
		t.Errorf("a limited person's list of names has %d units, want 2", len(names))
	}
	if status, _ := f.do(f.owner, true, http.MethodGet, "/api/v1/business-units?figures=some", nil); status != http.StatusBadRequest {
		t.Errorf("figures=some = %d, want 400", status)
	}

	for _, hang := range []bool{false, true} {
		f.serve(brokenCounts{postgres.NewBusinessUnitRepository(&postgres.DB{DB: f.db}), hang})
		start := time.Now()
		units = get(f.owner, true, "")
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("the list waited %s for the counts", took)
		}
		want("counts not read", units[f.viaA.String()], 1.0, nil)
		want("counts not read, no assets", units[f.other.String()], 0.0, 0.0)
	}
}

// A unit whose assets all come through a group is not an empty one: a person
// who may not see it may not change it by its id either.
func TestBusinessUnitHiddenGroupUnitIsNotWritable(t *testing.T) {
	f := newUnitFixture(t)
	path := "/api/v1/business-units/" + f.viaB.String()
	status, body := f.do(f.memberA, false, http.MethodPut, path, map[string]any{"name": "taken over"})
	if status != http.StatusNotFound {
		t.Errorf("PUT a hidden unit = %d (%.200s), want 404", status, body)
	}
	var name string
	if err := f.db.QueryRowContext(t.Context(), `SELECT name FROM business_units WHERE id = $1`, f.viaB.String()).Scan(&name); err != nil || name != "grp-viaB" {
		t.Errorf("the hidden unit is now %q (%v)", name, err)
	}
	// An empty unit (just created) stays changeable, as before.
	if status, body = f.do(f.memberA, false, http.MethodPut, "/api/v1/business-units/"+f.other.String(), map[string]any{"name": "mine"}); status != http.StatusOK {
		t.Errorf("PUT an empty unit = %d (%.200s), want 200", status, body)
	}
}

// Criticality reaches every member asset, so a restricted person may change it
// only when all of them are in their scope, group members included.
func TestBusinessUnitCriticalityCountsGroupMembers(t *testing.T) {
	f := newUnitFixture(t)
	perms := append(append([]string(nil), dsMemberPerms...), permission.PriorityRulesWrite.String())
	path := "/api/v1/business-units/" + f.viaA.String()
	raise := map[string]any{"name": "grp-viaA", "criticality": "critical"}
	f.exec(`INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1, $2)`, f.groupA.String(), f.assetB.String())
	// A direct link makes the unit visible whatever the group rule says, so
	// this test is about the change alone.
	f.exec(`INSERT INTO business_unit_assets (id, tenant_id, business_unit_id, asset_id) VALUES ($1, $2, $3, $4)`,
		shared.NewID().String(), f.tenant.String(), f.viaA.String(), f.assetA.String())
	if status, body := f.doWithPerms(f.memberA, perms, http.MethodPut, path, raise); status != http.StatusForbidden {
		t.Errorf("raise the criticality of a unit with an asset outside the scope = %d (%.200s), want 403", status, body)
	}
	f.exec(`DELETE FROM asset_group_members WHERE asset_group_id = $1 AND asset_id = $2`, f.groupA.String(), f.assetB.String())
	if status, body := f.doWithPerms(f.memberA, perms, http.MethodPut, path, raise); status != http.StatusOK {
		t.Errorf("raise it when every asset is in scope = %d (%.200s), want 200", status, body)
	}
}

// linkedUnit is the unit the group links to, "" for none.
func (f *unitFixture) linkedUnit(group string) string {
	f.t.Helper()
	var unit string
	if err := f.db.QueryRowContext(f.t.Context(), `SELECT COALESCE(business_unit_id::text, '') FROM asset_groups WHERE id = $1`, group).Scan(&unit); err != nil {
		f.t.Fatal(err)
	}
	return unit
}

// saveGroup sends a group write as the person, who holds the permissions to
// change groups and their unit: what stops them is their data scope alone.
func (f *unitFixture) saveGroup(user shared.ID, admin bool, method, path string, body map[string]any) (int, string) {
	f.t.Helper()
	if admin {
		return f.do(user, true, method, path, body)
	}
	return f.doWithPerms(user, append(append([]string(nil), dsMemberPerms...), permission.AssetGroupsWrite.String(), permission.PriorityRulesWrite.String()), method, path, body)
}

func (f *unitFixture) createGroup(user shared.ID, admin bool, name, unit string, assets ...shared.ID) string {
	f.t.Helper()
	ids := []string{}
	for _, a := range assets {
		ids = append(ids, a.String())
	}
	status, body := f.saveGroup(user, admin, http.MethodPost, "/api/v1/asset-groups", map[string]any{
		"name": name, "environment": "production", "criticality": "medium", "business_unit": unit, "existing_asset_ids": ids,
	})
	var out struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal([]byte(body), &out) != nil || out.ID == "" {
		f.t.Fatalf("create group %s = %d (%.300s)", name, status, body)
	}
	return out.ID
}

// A group shows its unit to whoever may see one of its assets, so a restricted
// person must not open a hidden unit by typing its name on their own group.
func TestBusinessUnitNotOpenedByTypingItsName(t *testing.T) {
	f := newUnitFixture(t)
	hidden := f.createGroup(f.memberA, false, "typed a hidden name", "grp-viaB", f.assetA)
	unknown := f.createGroup(f.memberA, false, "typed an unknown name", "no such unit", f.assetA)
	if a, b := f.linkedUnit(hidden), f.linkedUnit(unknown); a != "" || b != "" {
		t.Errorf("the hidden name links %q and the unknown one %q, want none for both", a, b)
	}
	f.wantUnits("after creating the groups", f.memberA, false, "grp-parent", "grp-viaA")

	put := func(user shared.ID, admin bool, group string, body map[string]any) {
		t.Helper()
		if status, answer := f.saveGroup(user, admin, http.MethodPut, "/api/v1/asset-groups/"+group, body); status != http.StatusOK {
			t.Fatalf("PUT group = %d (%.200s)", status, answer)
		}
	}
	put(f.memberA, false, unknown, map[string]any{"business_unit": "GRP-VIAB"})
	if got := f.linkedUnit(unknown); got != "" {
		t.Errorf("changing the label to the hidden name links %q", got)
	}
	f.wantUnits("after changing the label", f.memberA, false, "grp-parent", "grp-viaA")

	// A unit they see links as before, and so does any unit for an administrator.
	put(f.memberA, false, unknown, map[string]any{"business_unit": "grp-viaA"})
	if got := f.linkedUnit(unknown); got != f.viaA.String() {
		t.Errorf("the label of a visible unit links %q, want %s", got, f.viaA)
	}
	if got := f.linkedUnit(f.createGroup(f.owner, true, "by an administrator", "grp-viaB")); got != f.viaB.String() {
		t.Errorf("an administrator's label links %q, want %s", got, f.viaB)
	}
}

// Saving a group without touching its unit keeps the link, also when the
// person cannot see that unit (an empty group is theirs to edit).
func TestBusinessUnitLinkSurvivesAnotherEdit(t *testing.T) {
	f := newUnitFixture(t)
	group := f.createGroup(f.owner, true, "empty group of a hidden unit", "grp-viaB")
	if status, body := f.saveGroup(f.memberA, false, http.MethodPut, "/api/v1/asset-groups/"+group, map[string]any{"description": "edited"}); status != http.StatusOK {
		t.Fatalf("PUT group = %d (%.200s)", status, body)
	}
	if got := f.linkedUnit(group); got != f.viaB.String() {
		t.Errorf("the link is %q after an edit of the description, want %s", got, f.viaB)
	}
}

// An asset added to a group joins the group's unit and shows it to everyone who
// may see the asset. A restricted person may fill an empty group, so no way of
// adding members may open a unit they do not already see.
func TestBusinessUnitNotOpenedByFillingItsGroup(t *testing.T) {
	name := func(f *unitFixture) string {
		var assetName string
		if err := f.db.QueryRowContext(t.Context(), `SELECT name FROM assets WHERE id = $1`, f.assetA.String()).Scan(&assetName); err != nil {
			t.Fatal(err)
		}
		return assetName
	}
	rule := func(f *unitFixture) map[string]any {
		return map[string]any{"v": 1, "domains": []map[string]any{{"name": name(f)}}}
	}
	ways := []struct {
		name, method, path string
		body               func(f *unitFixture) map[string]any
	}{
		{"by id", http.MethodPost, "/assets", func(f *unitFixture) map[string]any {
			return map[string]any{"asset_ids": []string{f.assetA.String()}}
		}},
		{"by a pasted list", http.MethodPost, "/assets/paste", func(f *unitFixture) map[string]any { return map[string]any{"text": name(f)} }},
		{"by a filter", http.MethodPost, "/assets/matching", func(f *unitFixture) map[string]any { return map[string]any{"rule": rule(f)} }},
		{"by a rule", http.MethodPut, "/rule", func(f *unitFixture) map[string]any { return map[string]any{"rule": rule(f)} }},
	}
	for _, w := range ways {
		t.Run(w.name, func(t *testing.T) {
			f := newUnitFixture(t)
			// Two empty groups of the hidden unit: one the person cannot see,
			// and one a rule of their team names, which they do see.
			unseen := f.createGroup(f.owner, true, "unseen empty group", "grp-viaB")
			named := f.createGroup(f.owner, true, "named by the team rule", "grp-viaB")
			team := shared.NewID().String()
			f.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1::uuid, $2, 'unit team', $1::text)`, team, f.tenant.String())
			f.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, team, f.memberA.String())
			f.exec(`INSERT INTO group_asset_scope_rules (tenant_id, group_id, name, rule_type, match_asset_group_ids) VALUES ($1, $2, 'r', 'asset_group_match', ARRAY[$3]::uuid[])`,
				f.tenant.String(), team, named)
			if status, body := f.do(f.memberA, false, http.MethodGet, "/api/v1/asset-groups/"+named, nil); status != http.StatusOK {
				t.Fatalf("the group the team rule names = %d (%.200s), want 200", status, body)
			}
			for _, group := range []string{unseen, named} {
				if status, body := f.saveGroup(f.memberA, false, w.method, "/api/v1/asset-groups/"+group+w.path, w.body(f)); status != http.StatusForbidden {
					t.Errorf("fill a group of a hidden unit = %d (%.200s), want 403", status, body)
				}
			}
			f.wantUnits("after trying", f.memberA, false, "grp-parent", "grp-viaA")

			// A group without a unit, and one of a unit they see, fill as
			// before; so does any group for an administrator.
			for what, group := range map[string]string{
				"without a unit":    f.createGroup(f.memberA, false, "no unit", ""),
				"of a visible unit": f.createGroup(f.memberA, false, "visible unit", "grp-viaA"),
			} {
				if status, body := f.saveGroup(f.memberA, false, w.method, "/api/v1/asset-groups/"+group+w.path, w.body(f)); status >= 300 {
					t.Errorf("fill a group %s = %d (%.200s)", what, status, body)
				}
			}
			if status, body := f.saveGroup(f.owner, true, w.method, "/api/v1/asset-groups/"+unseen+w.path, w.body(f)); status >= 300 {
				t.Errorf("an administrator fills the group = %d (%.200s)", status, body)
			}
			f.wantUnits("after the administrator put their asset in", f.memberA, false, "grp-parent", "grp-viaA", "grp-viaB")
		})
	}
}

// The units above a visible one are visible, so an empty unit below a hidden
// one is not the person's to fill either.
func TestBusinessUnitParentNotOpenedByFillingAChild(t *testing.T) {
	f := newUnitFixture(t)
	child := shared.NewID()
	f.exec(`INSERT INTO business_units (id, tenant_id, name, parent_id) VALUES ($1, $2, 'grp-empty-child', $3)`, child.String(), f.tenant.String(), f.viaB.String())
	perms := append(append([]string(nil), dsMemberPerms...), permission.PriorityRulesWrite.String())
	add := func(unit shared.ID) (int, string) {
		return f.doWithPerms(f.memberA, perms, http.MethodPost, "/api/v1/business-units/"+unit.String()+"/assets", map[string]any{"asset_id": f.assetA.String()})
	}
	if status, body := add(child); status != http.StatusNotFound {
		t.Errorf("fill an empty unit below a hidden one = %d (%.200s), want 404", status, body)
	}
	f.wantUnits("after filling the child", f.memberA, false, "grp-parent", "grp-viaA")
	// Below a unit they see, an empty unit is theirs to fill, as before.
	f.exec(`UPDATE business_units SET parent_id = $2 WHERE id = $1`, child.String(), f.viaA.String())
	if status, body := add(child); status >= 300 {
		t.Errorf("fill an empty unit below a visible one = %d (%.200s)", status, body)
	}
}

// groupEditor holds what edits and deletes groups, without the permission for
// priority inputs.
var groupEditor = []string{ //nolint:gochecknoglobals // test fixture
	permission.AssetGroupsRead.String(), permission.AssetGroupsWrite.String(), permission.AssetGroupsDelete.String(), permission.AssetsRead.String(), permission.AssetsWrite.String(),
}

// The link of a group to a unit sets the criticality of its assets, so every
// way it can appear, change or go needs the permission that adds an asset to a
// unit. The rest of the group saves without it.
func TestGroupUnitNeedsPriorityPermission(t *testing.T) {
	f := newUnitFixture(t)
	const groups = "/api/v1/asset-groups"
	call := func(perms []string, method, path string, body map[string]any) (int, string) {
		return f.doWithPerms(f.memberFull, perms, method, path, body)
	}
	status := func(what string, want, got int, body string) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %d (%.250s), want %d", what, got, body, want)
		}
	}
	linked := f.createGroup(f.owner, true, "linked", "grp-viaA")
	free := f.createGroup(f.owner, true, "free", "")
	other := f.createGroup(f.owner, true, "names no unit yet", "Later")
	at := func(what, group, want string) {
		t.Helper()
		if got := f.linkedUnit(group); got != want {
			t.Errorf("%s: the link is %q, want %q", what, got, want)
		}
	}
	at("before", linked, f.viaA.String())

	s, b := call(groupEditor, http.MethodPost, groups, map[string]any{"name": "new", "environment": "production", "criticality": "high", "business_unit": "GRP-viaA"})
	status("create with a unit", http.StatusForbidden, s, b)
	for what, unit := range map[string]string{"change": "grp-viaB", "clear": "", "to a name of no unit": "nothing"} {
		s, b = call(groupEditor, http.MethodPut, groups+"/"+linked, map[string]any{"business_unit": unit, "description": "refused"})
		status(what, http.StatusForbidden, s, b)
	}
	s, b = call(groupEditor, http.MethodPut, groups+"/"+free, map[string]any{"business_unit": "grp-viaA"})
	status("set", http.StatusForbidden, s, b)
	at("set refused", free, "")
	var created int
	if err := f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM asset_groups WHERE tenant_id = $1 AND name = 'new'`, f.tenant.String()).Scan(&created); err != nil || created != 0 {
		t.Errorf("a refused create left %d groups (%v)", created, err)
	}
	s, b = call(groupEditor, http.MethodDelete, groups+"/"+linked, nil)
	status("delete", http.StatusForbidden, s, b)
	if s, b = call(groupEditor, http.MethodDelete, groups+"/bulk", map[string]any{"group_ids": []string{linked}}); !strings.Contains(b, `"failed":1`) {
		t.Errorf("a linked group is deleted in bulk: %d %s", s, b)
	}
	at("refused", linked, f.viaA.String())
	if s, b = f.do(f.owner, true, http.MethodGet, groups+"/"+linked, nil); strings.Contains(b, "refused") {
		t.Errorf("part of a refused edit is stored: %d %s", s, b)
	}

	// The rest saves, the unit sent back as it is; a label never becomes a
	// link by the way.
	s, b = call(groupEditor, http.MethodPut, groups+"/"+linked, map[string]any{"business_unit": "grp-viaA", "description": "kept"})
	status("another field", http.StatusOK, s, b)
	at("another field", linked, f.viaA.String())
	if s, b = call(groupEditor, http.MethodPatch, groups+"/bulk", map[string]any{"group_ids": []string{linked, free}, "environment": "staging"}); s != http.StatusOK || !strings.Contains(b, `"failed":0`) {
		t.Errorf("a bulk change of another field = %d (%.250s), want both groups changed", s, b)
	}
	at("a bulk change", linked, f.viaA.String())
	f.exec(`INSERT INTO business_units (id, tenant_id, name) VALUES ($1, $2, 'Later')`, shared.NewID().String(), f.tenant.String())
	s, b = call(groupEditor, http.MethodPut, groups+"/"+other, map[string]any{"description": "x"})
	status("a label that became a unit", http.StatusOK, s, b)
	at("a label that became a unit", other, "")
	s, b = call(groupEditor, http.MethodPost, groups+"/"+linked+"/assets", map[string]any{"asset_ids": []string{f.assetA.String()}})
	status("add an asset to a linked group", http.StatusOK, s, b)
	s, b = call(groupEditor, http.MethodPost, groups, map[string]any{"name": "plain", "environment": "production", "criticality": "high"})
	status("create without a unit", http.StatusCreated, s, b)
	s, b = call(groupEditor, http.MethodDelete, groups+"/"+free, nil)
	status("delete a group without a unit", http.StatusNoContent, s, b)

	// With the permission all of it works.
	both := append(append([]string(nil), groupEditor...), permission.PriorityRulesWrite.String())
	s, b = call(both, http.MethodPut, groups+"/"+linked, map[string]any{"business_unit": "grp-viaB"})
	status("change with the permission", http.StatusOK, s, b)
	at("change with the permission", linked, f.viaB.String())
	s, b = call(both, http.MethodDelete, groups+"/"+linked, nil)
	status("delete with the permission", http.StatusNoContent, s, b)
}

// A person without the permission learns nothing about a unit they cannot see.
func TestGroupUnitPermissionHidesUnits(t *testing.T) {
	f := newUnitFixture(t)
	const groups = "/api/v1/asset-groups"
	call := func(method, path string, body map[string]any) int {
		s, _ := f.doWithPerms(f.memberA, groupEditor, method, path, body)
		return s
	}
	hidden := f.createGroup(f.owner, true, "empty of a hidden unit", "grp-viaB")
	unlinked := f.createGroup(f.owner, true, "empty of no unit", "none")
	for what, body := range map[string]map[string]any{
		"another field":    {"description": "x"},
		"a hidden name":    {"business_unit": "grp-viaB"},
		"an unknown name":  {"business_unit": "nobody"},
		"clear the label":  {"business_unit": ""},
		"the hidden again": {"business_unit": "GRP-VIAB"},
	} {
		a, b := call(http.MethodPut, groups+"/"+hidden, body), call(http.MethodPut, groups+"/"+unlinked, body)
		if a != b || a != http.StatusOK {
			t.Errorf("%s: %d for a group of a hidden unit, %d for one of no unit, want 200 for both", what, a, b)
		}
	}
	if got := f.linkedUnit(hidden); got != f.viaB.String() {
		t.Errorf("the hidden link is %q, want it unchanged", got)
	}
	if got := f.linkedUnit(unlinked); got != "" {
		t.Errorf("typing a hidden name made a link to %s", got)
	}
	if a, b := call(http.MethodDelete, groups+"/"+hidden, nil), call(http.MethodDelete, groups+"/"+unlinked, nil); a != b {
		t.Errorf("deleting tells them apart: %d and %d", a, b)
	}
}
