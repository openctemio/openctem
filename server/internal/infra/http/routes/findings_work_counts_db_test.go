package routes

// The work views by whose turn a finding is (waiting_check, waiting_fix,
// being_retested; docs/architecture/findings-work-views.md) and the capped
// quick view counts (count=capped).

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var turnViewKeys = []string{"waiting_check", "waiting_fix", "being_retested"}

// turnFinding adds one finding in status; retest is "", "running" or
// "expired", waiting adds a status request that waits for a decision.
func (h *gsHarness) turnFinding(tenant, asset, status, retest string, waiting bool, campaign any) string {
	id := shared.NewID().String()
	source := "sast"
	if campaign != nil {
		source = "pentest"
	}
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, pentest_campaign_id)
		VALUES ($1::uuid, $2, $3, $4, 'turn-tool', 'turn finding', 'medium', $1::text, $5, $6)`, id, tenant, asset, source, status, campaign)
	if retest != "" {
		deadline := "now() + interval '1 hour'"
		if retest == "expired" {
			deadline = "now() - interval '1 hour'"
		}
		h.exec(`INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, prior_status, template_id, target, deadline_at)
			VALUES ($1, $2, $3, 'manual', 'confirmed', 'tpl', 'https://a.example.com', `+deadline+`)`, shared.NewID().String(), tenant, id)
	}
	if waiting {
		h.exec(`INSERT INTO finding_status_approvals (id, tenant_id, finding_id, requested_status, justification, status)
			VALUES ($1, $2, $3, 'false_positive', 'turn', 'pending')`, shared.NewID().String(), tenant, id)
	}
	return id
}

// seedTurns adds, on one asset, every status once; open ones: check 3, fix 2,
// approver 1, being retested 1.
func (h *gsHarness) seedTurns(tenant, asset string) {
	first := h.turnFinding(tenant, asset, "new", "", false, nil)
	// A duplicate names the finding it repeats.
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, duplicate_of)
		VALUES ($1::uuid, $2, $3, 'sast', 'turn-tool', 'turn finding', 'medium', $1::text, 'duplicate', $4)`, shared.NewID().String(), tenant, asset, first)
	h.turnFinding(tenant, asset, "fix_applied", "", false, nil)
	h.turnFinding(tenant, asset, "fix_applied", "expired", false, nil)
	h.turnFinding(tenant, asset, "confirmed", "", false, nil)
	h.turnFinding(tenant, asset, "in_progress", "", false, nil)
	h.turnFinding(tenant, asset, "confirmed", "", true, nil)
	h.turnFinding(tenant, asset, "fix_applied", "running", false, nil)
	for _, st := range []string{"draft", "in_review", "resolved", "false_positive", "accepted"} {
		h.turnFinding(tenant, asset, st, "", false, nil)
	}
}

// turnCounts reads the active and the turn views, and fails when one differs
// from the total of the list its params open.
func (h *gsHarness) turnCounts(t *testing.T, c flCaller) map[string]int64 {
	t.Helper()
	keys := append([]string{"active"}, turnViewKeys...)
	qv, _, got := h.quickViewsLoose(t, c, "/api/v1/findings/quick-views?count=capped&views="+strings.Join(keys, ","))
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
		out[v.Key] = *v.Count
	}
	return out
}

// Each work view counts the list it opens: for the owner, a member limited to
// one asset (on and off a pentest campaign), a member with no asset and a
// member with no asset who is on the campaign. Another organization's findings
// change no figure.
func TestFindingQuickViews_TurnViewsEqualTheirLists(t *testing.T) {
	h := newGroupScopeHarness(t)
	tid, camp := h.tenant.String(), h.camp.String()
	owner := flCaller{"owner", h.owner, true}
	limited := flCaller{"limited", h.memberA, false}
	none := flCaller{"no-assets", h.memberFree, false}
	guest := flCaller{"campaign-only", h.memberStrict, false}
	join := func(u shared.ID) {
		h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`, tid, camp, u.String())
	}
	join(h.memberStrict)
	callers := []flCaller{owner, limited, none, guest}
	before := map[string]map[string]int64{}
	for _, c := range callers {
		before[c.name] = h.turnCounts(t, c)
	}

	a, b := h.assetA.String(), h.assetB.String()
	h.seedTurns(tid, a)
	h.seedTurns(tid, b)
	h.turnFinding(tid, a, "new", "", false, camp)
	h.turnFinding(tid, a, "confirmed", "", false, camp)
	h.turnFinding(tid, a, "fix_applied", "running", false, camp)

	grew := func(c flCaller, check, fix, retested int64) {
		t.Helper()
		after := h.turnCounts(t, c)
		want := map[string]int64{"waiting_check": check, "waiting_fix": fix, "being_retested": retested}
		for k, n := range want {
			if d := after[k] - before[c.name][k]; d != n {
				t.Errorf("%s %s grew by %d, want %d", c.name, k, d, n)
			}
		}
	}
	grew(owner, 7, 5, 3)
	grew(limited, 3, 2, 1)
	grew(none, 0, 0, 0)
	grew(guest, 0, 0, 0)
	// On the campaign the member also sees its findings, among them the
	// confirmed one the harness seeds on the same asset (one more to fix).
	join(h.memberA)
	grew(limited, 4, 4, 2)

	all := map[string]map[string]int64{}
	for _, c := range callers {
		all[c.name] = h.turnCounts(t, c)
	}
	other, otherAsset := shared.NewID().String(), shared.NewID().String()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other, "turn-"+other)
	t.Cleanup(func() { _, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other) })
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'turn-other.example.com', 'domain')`, otherAsset, other)
	h.seedTurns(other, otherAsset)
	for _, c := range callers {
		for k, n := range h.turnCounts(t, c) {
			if n != all[c.name][k] {
				t.Errorf("%s %s = %d after another organization's findings, was %d", c.name, k, n, all[c.name][k])
			}
		}
	}
}

// check + fix + approver + being retested are the open findings, each once.
func TestFindingQuickViews_TurnsAddUpToActive(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.seedTurns(h.tenant.String(), h.assetA.String())
	h.seedTurns(h.tenant.String(), h.assetB.String())
	for _, c := range []flCaller{{"owner", h.owner, true}, {"limited", h.memberA, false}} {
		counts := h.turnCounts(t, c)
		qv, _, _ := h.quickViewsLoose(t, c, "/api/v1/findings/quick-views?views=active")
		_, approver, _ := h.listIDs(t, c, qv.Views[0].Params+"&turn=approver")
		sum := counts["waiting_check"] + counts["waiting_fix"] + approver + counts["being_retested"]
		if approver == 0 || counts["being_retested"] == 0 || sum != counts["active"] {
			t.Errorf("%s check %d + fix %d + approver %d + platform %d = %d, active = %d", c.name,
				counts["waiting_check"], counts["waiting_fix"], approver, counts["being_retested"], sum, counts["active"])
		}
	}
}

// A finding of an out-of-scope asset is in no work view and in no list one
// opens.
func TestFindingQuickViews_TurnViewsLeaveOutOfScopeOut(t *testing.T) {
	h := newGroupScopeHarness(t)
	callers := []flCaller{{"owner", h.owner, true}, {"limited", h.memberA, false}}
	before := map[string]map[string]int64{}
	for _, c := range callers {
		before[c.name] = h.turnCounts(t, c)
	}
	// The flag is on the asset first: a finding takes it when it is added.
	h.exec(`UPDATE assets SET out_of_scope_kind = 'retired', out_of_scope_since = now() WHERE id = $1`, h.assetA.String())
	h.seedTurns(h.tenant.String(), h.assetA.String())
	for _, c := range callers {
		for k, n := range h.turnCounts(t, c) {
			if n != before[c.name][k] {
				t.Errorf("%s %s = %d with findings on an out-of-scope asset, was %d", c.name, k, n, before[c.name][k])
			}
		}
	}
	// The same findings on an asset in scope are counted.
	h.seedTurns(h.tenant.String(), h.assetB.String())
	if got := h.turnCounts(t, callers[0]); got["waiting_check"] <= before["owner"]["waiting_check"] {
		t.Errorf("owner = %v after findings on an asset in scope, was %v", got, before["owner"])
	}
}

// count=capped stops a view at 10,000 and says so; exactly 10,000 is exact.
func TestFindingQuickViews_CappedCount(t *testing.T) {
	h := newGroupScopeHarness(t)
	tid := h.tenant.String()
	owner := flCaller{"owner", h.owner, true}
	const path = "/api/v1/findings/quick-views?views=waiting_fix"
	read := func(query string) (int64, bool) {
		t.Helper()
		qv, _, _ := h.quickViewsLoose(t, owner, path+query)
		if len(qv.Views) != 1 || qv.Views[0].Count == nil {
			t.Fatalf("views = %+v", qv.Views)
		}
		return *qv.Views[0].Count, qv.Views[0].Capped
	}
	add := func(n int64, severity string) {
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT i, $1, $2, 'sast', 'cap-tool', 'm', $4, i::text, 'confirmed'
			FROM (SELECT gen_random_uuid() AS i FROM generate_series(1, $3::int)) g`, tid, h.assetA.String(), n, severity)
	}

	have, _ := read("")
	add(10000-have, "medium")
	if n, capped := read("&count=capped"); n != 10000 || capped {
		t.Errorf("at the cap = %d capped %v, want 10000 exact", n, capped)
	}
	add(1, "medium")
	if n, capped := read("&count=capped"); n != 10000 || !capped {
		t.Errorf("above the cap = %d capped %v, want 10000 capped", n, capped)
	}
	if n, capped := read(""); n != 10001 || capped {
		t.Errorf("without count= = %d capped %v, want 10001", n, capped)
	}

	// The count of what the preference leaves out says it is capped too.
	add(10001, "info")
	qv, _, _ := h.quickViewsLoose(t, owner, path+"&count=capped")
	v := qv.Views[0]
	if strings.Contains(v.Params, "informational=false") {
		if v.InformationalHidden == nil || *v.InformationalHidden != 10000 || !v.HiddenCapped {
			t.Errorf("informational hidden = %v capped %v, want 10000 capped", v.InformationalHidden, v.HiddenCapped)
		}
	} else {
		t.Logf("params %q keep informational findings", v.Params)
	}

	if status, _, body := h.listFindingsPath(t, owner, path+"&count=abc"); status != http.StatusBadRequest {
		t.Errorf("count=abc = %d, want 400: %.200s", status, body)
	}
}
