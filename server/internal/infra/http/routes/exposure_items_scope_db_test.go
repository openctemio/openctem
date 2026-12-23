package routes

// GET /attack-surface/exposures (and /stats, /assets): an exposure is visible
// exactly when its asset is. Another tenant's exposures, exposures of assets
// outside the caller's data scope and exposures without an asset (in no one's
// scope) never reach a restricted member, in the list, the counts, the
// by-asset form or a search; a member with no scope row sees nothing. The
// monitoring state and the primary marker come from the tenant's own scope
// entries.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	expItemOrphan = "exp-item-orphan-SECRET leak"
	expItemOther  = "exp-item-other-tenant SECRET"
)

func (h *dsHarness) seedExposureItems() {
	h.t.Helper()
	t := h.tenant.String()
	// An exposure without an asset (a leaked credential), in progress.
	orphan := shared.NewID()
	h.exec(`INSERT INTO exposure_events (id, tenant_id, event_type, title, fingerprint, source, severity, state)
		VALUES ($1::uuid, $2, 'credential_leaked', $3, $1::text, 'ds', 'critical', 'in_progress')`, orphan.String(), t, expItemOrphan)
	// A1 is a root domain of the organization: a permanent domain scope
	// entry on it makes it primary and monitored.
	h.exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern, status) VALUES ($1, 'domain', $2, 'active')`,
		t, "*."+dsMarkerAssetA)

	// Another tenant with the same kind of data.
	other, otherAsset := shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other.String(), "exp-items-other-"+other.String())
	h.t.Cleanup(func() { _, _ = h.db.Exec(`DELETE FROM tenants WHERE id = $1`, other.String()) })
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, $3, 'domain', 'public', 'high')`,
		otherAsset.String(), other.String(), dsMarkerAssetA)
	h.exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern, status) VALUES ($1, 'domain', $2, 'active')`,
		other.String(), "*."+dsMarkerAssetA)
	h.exec(`INSERT INTO exposure_events (id, tenant_id, asset_id, event_type, title, fingerprint, source, severity, state)
		VALUES ($1::uuid, $2, $3, 'port_open', $4, $1::text, 'ds', 'high', 'active')`,
		shared.NewID().String(), other.String(), otherAsset.String(), expItemOther)
}

type expItemsList struct {
	Total int `json:"total"`
	Data  []struct {
		Title                string `json:"title"`
		AssetName            string `json:"asset_name"`
		AssetPrimary         bool   `json:"asset_primary"`
		AssetMonitoringState string `json:"asset_monitoring_state"`
		DisplayCategory      string `json:"display_category"`
		Severity             string `json:"severity"`
	} `json:"data"`
}

func decodeExpItems(t *testing.T, body string) expItemsList {
	t.Helper()
	var r expItemsList
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
	return r
}

func TestExposureItems_DataScopeAndTenant_DB(t *testing.T) {
	h := newDSHarness(t)
	h.seedExposureItems()
	const list = "/api/v1/attack-surface/exposures"

	// The scoped member sees only the exposure on A1.
	st, body := h.do(h.memberA, false, http.MethodGet, list, nil)
	if r := decodeExpItems(t, body); st != http.StatusOK || r.Total != 1 || len(r.Data) != 1 ||
		r.Data[0].AssetName != dsMarkerAssetA || strings.Contains(body, "SECRET") {
		t.Fatalf("memberA list = %d %s", st, body)
	}
	st, body = h.do(h.memberA, false, http.MethodGet, list+"/stats", nil)
	if st != http.StatusOK || !strings.Contains(body, `"total":1`) || !strings.Contains(body, `"exposed_ports":1`) ||
		strings.Contains(body, "credentials_data") {
		t.Fatalf("memberA stats = %d %s", st, body)
	}
	st, body = h.do(h.memberA, false, http.MethodGet, list+"/assets", nil)
	if st != http.StatusOK || !strings.Contains(body, `"total":1`) || strings.Contains(body, dsMarkerAssetB) {
		t.Fatalf("memberA by asset = %d %s", st, body)
	}
	// Searches and filters on B's values find nothing for the member.
	for _, q := range []string{"?q=SECRET", "?asset_name_contains=dsb", "?asset_id=" + h.assetB.String(),
		"?category=credentials_data", "?state=in_progress"} {
		if st, body := h.do(h.memberA, false, http.MethodGet, list+q, nil); st != http.StatusOK ||
			decodeExpItems(t, body).Total != 0 || strings.Contains(body, "SECRET") {
			t.Errorf("memberA %s = %d %s, want empty", q, st, body)
		}
	}
	// A member with no scope row sees nothing.
	for _, p := range []string{list, list + "/assets"} {
		if st, body := h.do(h.memberStrict, false, http.MethodGet, p, nil); st != http.StatusOK || decodeExpItems(t, body).Total != 0 {
			t.Errorf("member without scope %s = %d %s", p, st, body)
		}
	}
	if st, body := h.do(h.memberStrict, false, http.MethodGet, list+"/stats", nil); st != http.StatusOK || !strings.Contains(body, `"total":0`) {
		t.Errorf("member without scope stats = %d %s", st, body)
	}

	// The owner sees the tenant's three exposures (most severe first), never
	// another tenant's.
	st, body = h.do(h.owner, true, http.MethodGet, list, nil)
	r := decodeExpItems(t, body)
	if st != http.StatusOK || r.Total != 3 || strings.Contains(body, expItemOther) || r.Data[0].Severity != "critical" {
		t.Fatalf("owner list = %d %s", st, body)
	}
	st, body = h.do(h.owner, true, http.MethodGet, list+"/stats", nil)
	if st != http.StatusOK || !strings.Contains(body, `"total":3`) || !strings.Contains(body, `"exposed_ports":2`) ||
		!strings.Contains(body, `"credentials_data":1`) || !strings.Contains(body, `"in_progress":1`) {
		t.Fatalf("owner stats = %d %s", st, body)
	}

	// Monitoring state and primary marker: A1 is a root domain in scope, B1
	// is covered by no scope entry (and unclassified assets are not scanned).
	st, body = h.do(h.owner, true, http.MethodGet, list+"?asset_monitoring_state=monitored&state=active,in_progress", nil)
	r = decodeExpItems(t, body)
	if st != http.StatusOK || r.Total != 1 || r.Data[0].AssetName != dsMarkerAssetA || !r.Data[0].AssetPrimary ||
		r.Data[0].AssetMonitoringState != "monitored" {
		t.Fatalf("owner monitored = %d %s", st, body)
	}
	st, body = h.do(h.owner, true, http.MethodGet, list+"?asset_monitoring_state=not_monitored", nil)
	r = decodeExpItems(t, body)
	if st != http.StatusOK || r.Total != 1 || r.Data[0].AssetName != dsMarkerAssetB || r.Data[0].AssetPrimary {
		t.Fatalf("owner not monitored = %d %s", st, body)
	}
	if st, body := h.do(h.owner, true, http.MethodGet, list+"?primary=true", nil); st != http.StatusOK || decodeExpItems(t, body).Total != 1 {
		t.Errorf("owner primary = %d %s", st, body)
	}
	if st, body := h.do(h.owner, true, http.MethodGet, list+"?category=exposed_ports&sort=asset_name", nil); st != http.StatusOK ||
		decodeExpItems(t, body).Total != 2 {
		t.Errorf("owner category = %d %s", st, body)
	}

	// Grouped by asset: the two assets with exposures, never the orphan.
	st, body = h.do(h.owner, true, http.MethodGet, list+"/assets", nil)
	if st != http.StatusOK || !strings.Contains(body, `"total":2`) || !strings.Contains(body, `"top_severity":"high"`) ||
		strings.Contains(body, expItemOrphan) || !strings.Contains(body, `"asset_primary":true`) {
		t.Fatalf("owner by asset = %d %s", st, body)
	}
	if st, _ := h.do(h.owner, true, http.MethodGet, list+"?nonsense=1", nil); st != http.StatusBadRequest {
		t.Errorf("unknown param = %d, want 400", st)
	}
	if st, _ := h.do(h.owner, true, http.MethodGet, list+"?asset_monitoring_state=bogus", nil); st != http.StatusBadRequest {
		t.Errorf("bad enum = %d, want 400", st)
	}
}

// Exposures of assets that are not ours, retired or archived are left out
// unless the filter asks for them, and the split by reason stays inside the
// caller's data scope. An asset that only must not be scanned keeps its
// exposures in the list, and the row says so.
func TestExposureItemsLeaveHiddenOut_DB(t *testing.T) {
	h := newDSHarness(t)
	h.seedExposureItems()
	const list = "/api/v1/attack-surface/exposures"
	hide := func(asset shared.ID, name, kind string) {
		// The exclusion too: the monitoring state reads it.
		h.exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, created_by, kind)
			VALUES ($1, 'domain', $2, 'test', 'active', 'a', now(), 'r', $3)`, h.tenant.String(), name, kind)
		h.exec(`UPDATE assets SET out_of_scope_kind = $2, out_of_scope_since = now() WHERE id = $1`, asset.String(), kind)
		h.exec(`UPDATE exposure_events x SET asset_out_of_scope = out_of_scope_hides(a.out_of_scope_kind) FROM assets a WHERE a.id = x.asset_id AND a.id = $1`, asset.String())
	}
	hide(h.assetA, dsMarkerAssetA, "do_not_scan")
	hide(h.assetB, dsMarkerAssetB, "retired")
	partner := shared.NewID()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, 'partner.example.com', 'host', 'active')`, partner.String(), h.tenant.String())
	h.exec(`INSERT INTO exposure_events (tenant_id, asset_id, event_type, title, fingerprint, source, severity, state)
		VALUES ($1, $2::uuid, 'port_open', 'partner port', 'partner-' || $2::text, 'ds', 'low', 'active')`, h.tenant.String(), partner.String())
	hide(partner, "partner.example.com", "not_ours")
	old := shared.NewID()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status, out_of_scope_kind, out_of_scope_since) VALUES ($1, $2, 'old.example.com', 'host', 'archived', 'archived', now())`,
		old.String(), h.tenant.String())
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		h.memberA.String(), h.tenant.String(), old.String())
	h.exec(`INSERT INTO exposure_events (tenant_id, asset_id, event_type, title, fingerprint, source, severity, state)
		VALUES ($1, $2::uuid, 'port_open', 'old port', 'old-' || $2::text, 'ds', 'low', 'active')`, h.tenant.String(), old.String())

	kinds := map[string]string{dsMarkerAssetA: "do_not_scan", dsMarkerAssetB: "retired", "old.example.com": "archived", "partner.example.com": "not_ours", "": ""}
	for _, c := range []struct {
		name, query, reasons string
		user                 shared.ID
		admin                bool
		assets               string
	}{
		{"member, hidden ones", "?out_of_scope=only", `map[archived:1]`, h.memberA, false, "old.example.com"},
		{"member, default", "", `map[]`, h.memberA, false, dsMarkerAssetA},
		{"owner, hidden ones", "?out_of_scope=only", `map[archived:1 not_ours:1 retired:1]`, h.owner, true, dsMarkerAssetB + ",old.example.com,partner.example.com"},
		{"owner, default", "", `map[]`, h.owner, true, "," + dsMarkerAssetA},
		{"owner, the page's default", "?out_of_scope=exclude&asset_monitoring_state=monitored,out_of_scope", `map[]`, h.owner, true, dsMarkerAssetA},
		{"owner, the page's hidden ones", "?out_of_scope=only&asset_monitoring_state=monitored,out_of_scope,irrelevant,inactive",
			`map[archived:1 not_ours:1 retired:1]`, h.owner, true, dsMarkerAssetB + ",old.example.com,partner.example.com"},
		// Links made before the default was "monitored or do not scan".
		{"old link, monitored", "?asset_monitoring_state=monitored", `map[]`, h.owner, true, ""},
		{"old link, out of scope", "?asset_monitoring_state=out_of_scope", `map[retired:1]`, h.owner, true, dsMarkerAssetA + "," + dsMarkerAssetB},
		{"old link, not ours", "?asset_monitoring_state=irrelevant", `map[not_ours:1]`, h.owner, true, "partner.example.com"},
		{"old link, inactive or archived", "?asset_monitoring_state=inactive", `map[archived:1]`, h.owner, true, "old.example.com"},
	} {
		status, body := h.do(c.user, c.admin, http.MethodGet, list+c.query, nil)
		var rows struct {
			Data []struct {
				Asset string `json:"asset_name"`
				Kind  string `json:"asset_out_of_scope_kind"`
				Out   bool   `json:"asset_out_of_scope"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &rows); err != nil || status != http.StatusOK {
			t.Fatalf("%s: %d %s", c.name, status, body)
		}
		var got []string
		for _, r := range rows.Data {
			got = append(got, r.Asset)
			if r.Kind != kinds[r.Asset] || r.Out != (r.Kind != "" && r.Kind != "do_not_scan") {
				t.Errorf("%s: the row on %q says %q, hidden %v", c.name, r.Asset, r.Kind, r.Out)
			}
		}
		slices.Sort(got)
		if strings.Join(got, ",") != c.assets {
			t.Errorf("%s: exposures on %q, want %q", c.name, strings.Join(got, ","), c.assets)
		}
		status, body = h.do(c.user, c.admin, http.MethodGet, list+"/stats"+c.query, nil)
		var stats struct {
			Total   int              `json:"total"`
			Reasons map[string]int64 `json:"out_of_scope_reasons"`
		}
		if err := json.Unmarshal([]byte(body), &stats); err != nil || status != http.StatusOK {
			t.Fatalf("%s stats: %d %s", c.name, status, body)
		}
		if stats.Total != len(rows.Data) || fmt.Sprint(stats.Reasons) != c.reasons {
			t.Errorf("%s: %d counted, by reason %v; want %d, %s", c.name, stats.Total, stats.Reasons, len(rows.Data), c.reasons)
		}
	}
}
