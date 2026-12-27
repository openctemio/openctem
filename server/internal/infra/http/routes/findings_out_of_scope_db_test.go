package routes

// Findings on out-of-scope assets are left out of the list, its stats, groups
// and quick views unless out_of_scope says otherwise, and the number a caller
// is told is hidden never reaches outside their tenant or data scope.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestFindingsListLeavesOutOfScopeOut(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.findings.SetAssetService(assetapp.NewAssetService(postgres.NewAssetRepository(&postgres.DB{DB: h.db}), logger.NewNop()))
	tid := h.tenant.String()
	ins := func(tenant, asset string) string {
		id := shared.NewID().String()
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, cve_id)
			VALUES ($1::uuid, $2, $3, 'va', 'oos-tool', 'out of scope', 'high', $1::text, 'new', 'CVE-2025-1111')`, id, tenant, asset)
		return id
	}
	flag := func(asset, kind string) {
		h.exec(`UPDATE assets SET out_of_scope_kind = $2, out_of_scope_since = now() WHERE id = $1`, asset, kind)
	}
	newAsset := func(tenant, name string) string {
		id := shared.NewID().String()
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`, id, tenant, name)
		return id
	}
	// A hidden asset memberA may see, one they may not, and another tenant's.
	mine, theirs := newAsset(tid, "oos-a.example.com"), newAsset(tid, "oos-b.example.com")
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, h.memberA.String(), tid, mine)
	other := shared.NewID().String()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other, "oos-"+other)
	t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other) })
	foreign := newAsset(other, "oos-a.example.com")
	flag(mine, "retired")
	flag(theirs, "archived")
	flag(foreign, "not_ours")
	visible := ins(tid, h.assetA.String())
	hiddenA, hiddenB := ins(tid, mine), ins(tid, theirs)
	foreignFinding := ins(other, foreign)

	owner, member := flCaller{"owner", h.owner, true}, flCaller{"memberA", h.memberA, false}
	for _, c := range []struct {
		who   flCaller
		query string
		want  []string
	}{
		{owner, "", []string{visible}},
		{owner, "&out_of_scope=exclude", []string{visible}},
		{owner, "&out_of_scope=only", []string{hiddenA, hiddenB}},
		{owner, "&out_of_scope=include", []string{visible, hiddenA, hiddenB}},
		{member, "", []string{visible}},
		{member, "&out_of_scope=only", []string{hiddenA}}, // never the one outside their data scope
		{member, "&out_of_scope=include", []string{visible, hiddenA}},
		{owner, "&asset_id=" + mine, nil},
		{owner, "&id=" + hiddenA, []string{hiddenA}}, // named by id: shown, marked
	} {
		got, total, body := h.listIDs(t, c.who, "tool_name=oos-tool"+c.query)
		slices.Sort(got)
		slices.Sort(c.want)
		if !slices.Equal(got, c.want) && (len(got) > 0 || len(c.want) > 0) || total != int64(len(c.want)) {
			t.Errorf("%s %q: %v (total %d), want %v", c.who.name, c.query, got, total, c.want)
		}
		if marked := strings.Count(body, `"asset_out_of_scope":true`); marked != len(slices.DeleteFunc(slices.Clone(c.want), func(id string) bool { return id == visible })) {
			t.Errorf("%s %q: %d rows marked out of scope", c.who.name, c.query, marked)
		}

		// Stats and groups run the same filter, so they give the same number.
		status, _, body := h.listFindingsPath(t, c.who, "/api/v1/findings/stats?tool_name=oos-tool"+c.query)
		var stats struct {
			Total int64 `json:"total"`
		}
		if err := json.Unmarshal([]byte(body), &stats); status != http.StatusOK || err != nil || stats.Total != int64(len(c.want)) {
			t.Errorf("%s stats %q: %d total %d (%v), want %d", c.who.name, c.query, status, stats.Total, err, len(c.want))
		}
	}

	// What is hidden is split by reason, inside the caller's data scope, and
	// each row says its own.
	for _, c := range []struct {
		who   flCaller
		query string
		want  string
	}{
		{member, "&out_of_scope=only", `map[retired:1]`}, // the archived one is outside their data scope
		{owner, "&out_of_scope=only", `map[archived:1 retired:1]`},
		{owner, "&out_of_scope=only&asset_id=" + theirs, `map[archived:1]`},
		{owner, "&out_of_scope=include", `map[]`},
		{owner, "", `map[]`},
	} {
		_, _, body := h.listIDs(t, c.who, "tool_name=oos-tool"+c.query)
		var out struct {
			Data []struct {
				AssetOutOfScope bool `json:"asset_out_of_scope"`
				Asset           struct {
					ID   string `json:"id"`
					Kind string `json:"out_of_scope_kind"`
				} `json:"asset"`
			} `json:"data"`
			Reasons map[string]int64 `json:"out_of_scope_reasons"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(out.Reasons); got != c.want {
			t.Errorf("%s %q: hidden by reason %s, want %s", c.who.name, c.query, got, c.want)
		}
		kinds := map[string]string{mine: "retired", theirs: "archived"}
		for _, row := range out.Data {
			if row.Asset.Kind != kinds[row.Asset.ID] || row.AssetOutOfScope != (row.Asset.Kind != "") {
				t.Errorf("%s %q: the row on %s says %q", c.who.name, c.query, row.Asset.ID, row.Asset.Kind)
			}
		}
	}

	// Opened by its link, a hidden finding answers and says so; another
	// organization's does not exist, nor one outside the member's data scope.
	for _, c := range []struct {
		who    flCaller
		id     string
		status int
	}{
		{owner, foreignFinding, http.StatusNotFound}, {member, hiddenB, http.StatusNotFound},
		{owner, hiddenA, http.StatusOK}, {member, hiddenA, http.StatusOK},
	} {
		status, _, body := h.listFindingsPath(t, c.who, "/api/v1/findings/"+c.id)
		if status != c.status || (status == http.StatusOK && (!strings.Contains(body, `"asset_out_of_scope":true`) || !strings.Contains(body, `"out_of_scope_kind":"retired"`))) {
			t.Errorf("%s opens %s: %d, want %d with the mark (%.200s)", c.who.name, c.id, status, c.status, body)
		}
	}

	if status, _, _ := h.listFindingsPath(t, owner, "/api/v1/findings?out_of_scope=maybe"); status != http.StatusBadRequest {
		t.Errorf("unknown value: %d, want 400", status)
	}

	// Back in scope: everything is where it was.
	h.exec(`UPDATE assets SET out_of_scope_kind = NULL, out_of_scope_since = NULL WHERE id = $1`, mine)
	h.exec(`UPDATE findings SET asset_out_of_scope = false WHERE asset_id = $1`, mine)
	if got, _, _ := h.listIDs(t, member, "tool_name=oos-tool"); len(got) != 2 {
		t.Errorf("back in scope: %v, want both", got)
	}
}

// The count per reason is a second read of the list's findings. It counts what
// the reader may open and nothing else: not a finding of an asset outside their
// data scope, and not one of a pentest campaign they are not on.
func TestOutOfScopeReasonsCountOnlyWhatTheReaderMaySee(t *testing.T) {
	h := newGroupScopeHarness(t)
	tid := h.tenant.String()
	archived, retired := shared.NewID().String(), shared.NewID().String()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, out_of_scope_kind, out_of_scope_since) VALUES
		($1, $3, 'reasons-a.example.com', 'host', 'archived', now()), ($2, $3, 'reasons-b.example.com', 'host', 'retired', now())`, archived, retired, tid)
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, h.memberA.String(), tid, archived)
	ins := func(asset, source string, campaign any) {
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, pentest_campaign_id)
			VALUES ($1::uuid, $2, $3, $4, 'oos-reasons', 'm', 'high', $1::text, 'confirmed', $5)`, shared.NewID().String(), tid, asset, source, campaign)
	}
	ins(archived, "va", nil)
	ins(archived, "pentest", h.camp.String())
	ins(retired, "va", nil)

	member, owner := flCaller{"memberA", h.memberA, false}, flCaller{"owner", h.owner, true}
	check := func(when string, who flCaller, total int64, want string) {
		t.Helper()
		_, got, body := h.listIDs(t, who, "tool_name=oos-reasons&out_of_scope=only")
		var out struct {
			Reasons map[string]int64 `json:"out_of_scope_reasons"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		if reasons := fmt.Sprint(out.Reasons); got != total || reasons != want {
			t.Errorf("%s, %s: list %d, by reason %s; want %d, %s", who.name, when, got, reasons, total, want)
		}
	}
	check("limited data scope, not on the campaign", member, 1, `map[archived:1]`)
	check("sees everything", owner, 3, `map[archived:2 retired:1]`)
	h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`, tid, h.camp.String(), h.memberA.String())
	check("limited data scope, on the campaign", member, 2, `map[archived:2]`)
}

// Fixed counts fixes: a finding closed because its asset left the scope is in
// Closed, not in Fixed, in the list and in the stats.
func TestFindingsFixedLeavesObsoleteOut(t *testing.T) {
	h := newGroupScopeHarness(t)
	for _, reason := range []string{"fixed", "out_of_scope"} {
		id := shared.NewID().String()
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, closure_reason, verification, resolved_at)
			VALUES ($1::uuid, $2, $3, 'va', 'oos-fixed', 'closed', 'high', $1::text, 'resolved', $4, 'none', now())`,
			id, h.tenant.String(), h.assetA.String(), reason)
	}
	owner := flCaller{"owner", h.owner, true}
	for state, want := range map[string]int64{"fixed": 1, "closed": 2, "all": 2} {
		if _, total, _ := h.listIDs(t, owner, "tool_name=oos-fixed&state="+state); total != want {
			t.Errorf("state=%s: %d, want %d", state, total, want)
		}
	}
	_, _, body := h.listFindingsPath(t, owner, "/api/v1/findings/stats?tool_name=oos-fixed")
	var stats struct {
		ByState map[string]int64 `json:"by_state"`
	}
	if err := json.Unmarshal([]byte(body), &stats); err != nil || stats.ByState["fixed"] != 1 {
		t.Errorf("stats by_state = %v (%v), want one fixed", stats.ByState, err)
	}
}
