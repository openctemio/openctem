package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// refreshHealth runs the reconciler's batches for a tenant to the end, in
// batches of two so the cursor is exercised.
func (h *dsHarness) refreshHealth(tenant string) {
	h.t.Helper()
	repo := postgres.NewAssetHealthRepository(&postgres.DB{DB: h.db})
	for range 100 {
		n, err := repo.RefreshBatch(context.Background(), tenant, 2)
		if err != nil {
			h.t.Fatalf("refresh: %v", err)
		}
		if n < 2 {
			return
		}
	}
	h.t.Fatal("refresh did not finish")
}

// listIDs is the ids GET /assets answers for params as the caller.
func (h *dsHarness) listIDs(user shared.ID, admin bool, params string) []string {
	h.t.Helper()
	status, body := h.do(user, admin, http.MethodGet, "/api/v1/assets?per_page=100&"+params, nil)
	if status != http.StatusOK {
		h.t.Fatalf("GET /assets?%s = %d (%.300s)", params, status, body)
	}
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		h.t.Fatal(err)
	}
	ids := make([]string, 0, len(out.Data))
	for _, a := range out.Data {
		ids = append(ids, a.ID)
	}
	return ids
}

type healthCase struct {
	name                            string
	user                            shared.ID
	admin                           bool
	wantDetails, wantLinks, notSeen []string
	notDetails                      []string
}

// Inventory health: the reconciler stores each gap; the figures and the
// list filter count only what the reader can see, never another
// organization's assets; a fixed asset leaves the list before the next
// refresh.
func TestInventoryHealth_FactsFiguresScopeAndIsolation(t *testing.T) {
	h := newDSHarness(t)
	tenant := h.tenant.String()
	ins := func(tenantID, name, typ, sub, crit, env, status string) string {
		id := shared.NewID().String()
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, sub_type, exposure, criticality, environment, status)
			VALUES ($1, $2, $3, $4, NULLIF($5, ''), 'private', $6, NULLIF($7, ''), $8)`, id, tenantID, name, typ, sub, crit, env, status)
		return id
	}
	grant := func(user shared.ID, asset string) {
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			user.String(), tenant, asset)
	}
	// h1: a host missing every recommended field, in memberA's scope.
	h1 := ins(tenant, "h1.example.com", "host", "", "none", "", "active")
	grant(h.memberA, h1)
	// h2: a host missing only its owner, outside memberA's scope.
	h2 := ins(tenant, "h2.example.com", "host", "", "high", "production", "active")
	// An inactive host asks nothing.
	inactive := ins(tenant, "old.example.com", "host", "", "none", "", "inactive")
	// p1: an open port no address exposes (missing link), in memberA's scope.
	p1 := ins(tenant, "192.0.2.10:22", "service", "open_port", "medium", "", "active")
	grant(h.memberA, p1)
	// p2: an open port its address exposes: no gap.
	ip := ins(tenant, "192.0.2.11", "ip_address", "", "medium", "", "active")
	p2 := ins(tenant, "192.0.2.11:443", "service", "open_port", "medium", "", "active")
	h.exec(`INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type) VALUES ($1, $2, $3, 'exposes')`, tenant, ip, p2)
	// A stale name in memberA's scope: not seen lately.
	stale := ins(tenant, "gone.example.com", "domain", "", "medium", "", "stale")
	grant(h.memberA, stale)

	// Another organization whose assets match every figure.
	other := shared.NewID().String()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other, "hl-other-"+other)
	h.t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other) })
	oh := ins(other, "oh.example.com", "host", "", "none", "", "active")
	op := ins(other, "198.51.100.1:22", "service", "open_port", "medium", "", "active")
	ins(other, "ogone.example.com", "domain", "", "medium", "", "stale")

	h.refreshHealth(tenant)
	h.refreshHealth(other)

	repo := postgres.NewAssetHealthRepository(&postgres.DB{DB: h.db})
	for _, c := range []struct {
		tenant, asset string
		fields, links []string
	}{
		{tenant, h1, []string{"owner", "environment", "criticality"}, nil},
		{tenant, h2, []string{"owner"}, nil},
		{tenant, inactive, nil, nil},
		{tenant, p1, nil, []string{"address"}},
		{tenant, p2, nil, nil},
		{other, oh, []string{"owner", "environment", "criticality"}, nil},
		{other, op, nil, []string{"address"}},
	} {
		f, l, err := repo.FactsOf(context.Background(), c.tenant, c.asset)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(f, c.fields) || !slices.Equal(l, c.links) {
			t.Errorf("facts of %s = %v %v, want %v %v", c.asset, f, l, c.fields, c.links)
		}
	}
	// Facts are never written across tenants.
	if f, l, _ := repo.FactsOf(context.Background(), other, h1); f != nil || l != nil {
		t.Errorf("tenant B holds a fact for tenant A's asset: %v %v", f, l)
	}

	details := "health=" + assetlist.HealthMissingDetails + "&attribution=approved"
	links := "health=" + assetlist.HealthMissingLink + "&attribution=approved"
	for _, c := range []healthCase{
		{name: "owner", user: h.owner, admin: true, wantDetails: []string{h1, h2}, wantLinks: []string{p1}, notSeen: []string{stale}},
		{name: "scoped member", user: h.memberA, wantDetails: []string{h1}, wantLinks: []string{p1}, notSeen: []string{stale}, notDetails: []string{h2}},
		{name: "member with no scope", user: h.memberStrict, notDetails: []string{h1, h2}},
	} {
		status, sum := h.attention(c.user, c.admin)
		if status != http.StatusOK {
			t.Fatalf("%s: summary = %d", c.name, status)
		}
		gotDetails := h.listIDs(c.user, c.admin, details)
		gotLinks := h.listIDs(c.user, c.admin, links)
		for _, id := range c.wantDetails {
			if !slices.Contains(gotDetails, id) {
				t.Errorf("%s: missing details list lacks %s", c.name, id)
			}
		}
		for _, id := range c.wantLinks {
			if !slices.Contains(gotLinks, id) {
				t.Errorf("%s: missing link list lacks %s", c.name, id)
			}
		}
		for _, id := range append([]string{oh, op, p2, inactive}, c.notDetails...) {
			if slices.Contains(gotDetails, id) || slices.Contains(gotLinks, id) {
				t.Errorf("%s: health lists hold %s", c.name, id)
			}
		}
		if int(sum.MissingDetails.Count) != len(gotDetails) || int(sum.MissingLink.Count) != len(gotLinks) {
			t.Errorf("%s: figures %d/%d, lists %d/%d", c.name, sum.MissingDetails.Count, sum.MissingLink.Count, len(gotDetails), len(gotLinks))
		}
		if want := h.listTotal(c.user, c.admin, assetlist.NotSeenLatelyParams); sum.NotSeenLately.Count != want {
			t.Errorf("%s: not seen lately = %d, the list says %d", c.name, sum.NotSeenLately.Count, want)
		}
		if sum.NotSeenLately.Count != int64(len(c.notSeen)) {
			t.Errorf("%s: not seen lately = %d, want %d", c.name, sum.NotSeenLately.Count, len(c.notSeen))
		}
		if c.wantDetails == nil && (sum.MissingDetails.Count != 0 || sum.MissingLink.Count != 0) {
			t.Errorf("%s: fail closed broken: %+v", c.name, sum)
		}
	}

	// A fixed asset leaves the list at once, before the next refresh.
	h.exec(`UPDATE assets SET environment = 'production', criticality = 'high' WHERE id = $1`, h1)
	h.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, h1, h.owner.String())
	if got := h.listIDs(h.owner, true, details); slices.Contains(got, h1) {
		t.Errorf("fixed asset still listed before the refresh: %v", got)
	}
	// The next refresh removes its fact.
	h.refreshHealth(tenant)
	if f, l, _ := repo.FactsOf(context.Background(), tenant, h1); f != nil || l != nil {
		t.Errorf("fact of a fixed asset kept: %v %v", f, l)
	}
}
