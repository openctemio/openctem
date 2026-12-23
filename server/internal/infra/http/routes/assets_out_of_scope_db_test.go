package routes

// The asset inventory leaves out-of-scope assets out unless out_of_scope says
// otherwise, and what it says is hidden stays inside the caller's tenant and
// data scope.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestInventoryLeavesOutOfScopeOut(t *testing.T) {
	h := newDSHarness(t)
	tenant := h.tenant.String()
	ins := func(tenantID, name, kind string) string {
		id := shared.NewID().String()
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status, out_of_scope_kind, out_of_scope_since)
			VALUES ($1, $2, $3, 'host', 'active', NULLIF($4, ''), CASE WHEN $4 <> '' THEN now() END)`,
			id, tenantID, name, kind)
		return id
	}
	other := shared.NewID().String()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other, "oosinv-"+other)
	t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other) })
	visible := ins(tenant, "oosinv-app.example.com", "do_not_scan") // listed like any other, with its reason
	mine, theirs := ins(tenant, "oosinv-fragile.example.com", "retired"), ins(tenant, "oosinv-secret.example.com", "retired")
	archived := ins(tenant, "oosinv-old.example.com", "archived")
	h.exec(`UPDATE assets SET status = 'archived' WHERE id = $1`, archived)
	ins(other, "oosinv-fragile.example.com", "retired")
	for _, a := range []string{visible, mine} {
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
			h.memberA.String(), tenant, a)
	}

	total := func(user shared.ID, admin bool, params string) int64 {
		t.Helper()
		status, body := h.do(user, admin, http.MethodGet, "/api/v1/assets?per_page=1&"+params, nil)
		var out struct {
			Total int64 `json:"total"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil || status != http.StatusOK {
			t.Fatalf("GET /assets?%s = %d (%v)", params, status, err)
		}
		return out.Total
	}
	for _, c := range []struct {
		name  string
		user  shared.ID
		admin bool
		query string
		want  []string
	}{
		// Refusals first: nothing outside the member's data scope, ever.
		{"member, hidden ones", h.memberA, false, "&out_of_scope=only", []string{mine}},
		{"member, all", h.memberA, false, "&out_of_scope=include", []string{visible, mine}},
		{"member, search for one they may not see", h.memberA, false, "secret&out_of_scope=only", nil},
		{"member, default", h.memberA, false, "", []string{visible}},
		{"owner, default", h.owner, true, "", []string{visible}},
		{"owner, hidden ones", h.owner, true, "&out_of_scope=only", []string{mine, theirs, archived}},
		{"owner, search for a hidden one", h.owner, true, "fragile", nil},
		{"owner, how many matches are hidden", h.owner, true, "fragile&out_of_scope=only", []string{mine}},
		// A filter that already asks for them is not contradicted.
		{"owner, archived", h.owner, true, "&status=archived", []string{archived}},
		{"owner, by id", h.owner, true, "&ids=" + mine, []string{mine}},
	} {
		params := "search=oosinv-" + c.query
		got := h.listIDs(c.user, c.admin, params)
		slices.Sort(got)
		slices.Sort(c.want)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		if n := total(c.user, c.admin, params); n != int64(len(c.want)) {
			t.Errorf("%s: total %d, want %d", c.name, n, len(c.want))
		}
	}
	// What is hidden is split by reason, inside the caller's data scope, and
	// each row says its own.
	for _, c := range []struct {
		name  string
		user  shared.ID
		admin bool
		query string
		want  string
	}{
		{"member", h.memberA, false, "&out_of_scope=only", `map[retired:1]`},
		{"owner", h.owner, true, "&out_of_scope=only", `map[archived:1 retired:2]`},
		{"owner, a search", h.owner, true, "fragile&out_of_scope=only", `map[retired:1]`},
		{"owner, all", h.owner, true, "&out_of_scope=include", `map[]`},
		{"owner, default", h.owner, true, "", `map[]`},
	} {
		status, body := h.do(c.user, c.admin, http.MethodGet, "/api/v1/assets?search=oosinv-"+c.query, nil)
		var out struct {
			Data []struct {
				ID   string `json:"id"`
				Kind string `json:"out_of_scope_kind"`
				Out  bool   `json:"out_of_scope"`
			} `json:"data"`
			Reasons map[string]int64 `json:"out_of_scope_reasons"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil || status != http.StatusOK {
			t.Fatalf("%s: %d (%v)", c.name, status, err)
		}
		if got := fmt.Sprint(out.Reasons); got != c.want {
			t.Errorf("%s: hidden by reason %s, want %s", c.name, got, c.want)
		}
		kinds := map[string]string{visible: "do_not_scan", mine: "retired", theirs: "retired", archived: "archived"}
		for _, row := range out.Data {
			if row.Kind != kinds[row.ID] || row.Out != (row.ID != visible) {
				t.Errorf("%s: %s says %q (hidden %v), want %q", c.name, row.ID, row.Kind, row.Out, kinds[row.ID])
			}
		}
	}
	for _, path := range []string{"/api/v1/assets?out_of_scope=maybe", "/api/v1/assets/stats?out_of_scope=maybe"} {
		if status, _ := h.do(h.owner, true, http.MethodGet, path, nil); status != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", path, status)
		}
	}

	// The counts beside the list follow it.
	stats := func(user shared.ID, admin bool, params string) int64 {
		t.Helper()
		status, body := h.do(user, admin, http.MethodGet, "/api/v1/assets/stats?"+params, nil)
		var out struct {
			Total int64 `json:"total"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil || status != http.StatusOK {
			t.Fatalf("GET /assets/stats?%s = %d (%v)", params, status, err)
		}
		return out.Total
	}
	for _, c := range []struct {
		user  shared.ID
		admin bool
	}{{h.owner, true}, {h.memberA, false}} {
		for _, params := range []string{"", "out_of_scope=only", "out_of_scope=include"} {
			if got, want := stats(c.user, c.admin, params), total(c.user, c.admin, params); got != want {
				t.Errorf("stats %q (admin %v): %d, the list has %d", params, c.admin, got, want)
			}
		}
	}
	status, body := h.do(h.owner, true, http.MethodGet, "/api/v1/assets/overview", nil)
	var overview struct {
		Data []struct {
			Total int64 `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &overview); err != nil || status != http.StatusOK {
		t.Fatalf("GET /assets/overview = %d (%v)", status, err)
	}
	var counted int64
	for _, row := range overview.Data {
		counted += row.Total
	}
	if want := total(h.owner, true, ""); counted != want {
		t.Errorf("overview: %d, the list has %d", counted, want)
	}
}
