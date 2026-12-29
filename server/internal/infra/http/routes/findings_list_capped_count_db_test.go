package routes

// GET /findings?count=capped (docs/specs/findings-list-count.md): the total and
// the practice counts stop at 10,000, the rows stay the same, and a caller's
// tenant and data scope hold as on the exact list.

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type cappedList struct {
	Total       int64 `json:"total"`
	TotalPages  int   `json:"total_pages"`
	TotalCapped *bool `json:"total_capped"`
	Data        []struct {
		ID string `json:"id"`
	} `json:"data"`
	PracticeCounts *practiceCountsResponse `json:"practice_counts"`
}

func (l cappedList) ids() []string {
	out := make([]string, 0, len(l.Data))
	for _, d := range l.Data {
		out = append(out, d.ID)
	}
	return out
}

func (h *gsHarness) cappedList(t *testing.T, c flCaller, query string) cappedList {
	t.Helper()
	status, _, body := h.listFindingsPath(t, c, "/api/v1/findings?"+query)
	if status != http.StatusOK {
		t.Fatalf("%s GET /findings?%s = %d: %.300s", c.name, query, status, body)
	}
	var out cappedList
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// seedCountFindings adds n findings of one tool and practice on an asset.
func (h *gsHarness) seedCountFindings(tenant, asset, tool, practice string, n int) {
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, practice, practice_reason)
		SELECT gen_random_uuid(), $1::uuid, $2::uuid, 'va', $3::text, 'capped count', 'high', $3::text || '-' || $4::text || '-' || g, 'new', $4::text, 'test'
		FROM generate_series(1, $5::int) g`, tenant, asset, tool, practice, n)
}

func TestFindingListCappedCount_DB(t *testing.T) {
	h := newGroupScopeHarness(t)
	tid := h.tenant.String()
	owner := flCaller{"owner", h.owner, true}
	memberA := flCaller{"memberA", h.memberA, false}

	// "over" has 10,001 findings: 3 on the asset memberA sees, the rest on B.
	h.seedCountFindings(tid, h.assetA.String(), "over", "infra", 3)
	h.seedCountFindings(tid, h.assetB.String(), "over", "aspm", 9998)
	h.seedCountFindings(tid, h.assetA.String(), "small", "infra", 25)

	other, otherAsset := shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, other.String(), "cc-"+other.String())
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, other.String())
	})
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'cc-other.example.com', 'host')`, otherAsset.String(), other.String())
	h.seedCountFindings(other.String(), otherAsset.String(), "small", "infra", 7)

	for _, c := range []struct {
		name, query string
		caller      flCaller
		total       int64
		capped      bool
	}{
		{"small list", "tool_name=small&count=capped", owner, 25, false},
		{"over the limit", "tool_name=over&count=capped", owner, 10000, true},
		{"over the limit, not asked for", "tool_name=over", owner, 10001, false},
		{"limited person", "tool_name=over&count=capped", memberA, 3, false},
	} {
		got := h.cappedList(t, c.caller, c.query)
		if got.Total != c.total || (got.TotalCapped != nil) != c.capped {
			t.Errorf("%s: total %d, total_capped present %v; want %d, %v", c.name, got.Total, got.TotalCapped != nil, c.total, c.capped)
		}
		if got.TotalCapped != nil && !*got.TotalCapped {
			t.Errorf("%s: total_capped = false in the answer", c.name)
		}
	}

	// The rows and their order do not depend on the parameter.
	for _, q := range []string{"tool_name=over&per_page=50&page=3", "tool_name=small&per_page=10&page=3"} {
		exact, capped := h.cappedList(t, owner, q).ids(), h.cappedList(t, owner, q+"&count=capped").ids()
		if len(exact) == 0 || !slices.Equal(exact, capped) {
			t.Errorf("%s: rows differ with count=capped (%d and %d rows)", q, len(exact), len(capped))
		}
	}

	// Exactly 10,000 matches are an exact total.
	h.exec(`DELETE FROM findings WHERE tenant_id = $1 AND tool_name = 'over' AND fingerprint = 'over-aspm-1'`, tid)
	if got := h.cappedList(t, owner, "tool_name=over&count=capped"); got.Total != 10000 || got.TotalCapped != nil {
		t.Errorf("at the limit: total %d, total_capped present %v; want 10000 and absent", got.Total, got.TotalCapped != nil)
	}
}

func TestFindingFacetsCapped_DB(t *testing.T) {
	h := newGroupScopeHarness(t)
	tid := h.tenant.String()
	h.seedCountFindings(tid, h.assetB.String(), "facets", "aspm", 10001)
	h.seedCountFindings(tid, h.assetA.String(), "facets", "infra", 2)

	counts := func(c flCaller, query string) (map[string]int64, practiceCountsResponse) {
		got := h.cappedList(t, c, "tool_name=facets&include=practice_counts"+query)
		if got.PracticeCounts == nil {
			t.Fatalf("%s%s: no practice_counts", c.name, query)
		}
		by := map[string]int64{}
		for _, p := range got.PracticeCounts.Practices {
			by[p.Practice] = p.Count
		}
		return by, *got.PracticeCounts
	}
	owner := flCaller{"owner", h.owner, true}
	by, all := counts(owner, "&count=capped")
	if by["aspm"] != 10000 || by["infra"] != 2 || all.Total != 10000 || all.Vulnerabilities != 10000 {
		t.Errorf("capped counts = %v, total %d, vulnerabilities %d; want aspm 10000, infra 2, 10000, 10000", by, all.Total, all.Vulnerabilities)
	}
	by, all = counts(owner, "")
	if by["aspm"] != 10001 || by["infra"] != 2 || all.Total != 10003 || all.Vulnerabilities != 10003 {
		t.Errorf("exact counts = %v, total %d, vulnerabilities %d; want 10001, 2, 10003, 10003", by, all.Total, all.Vulnerabilities)
	}
	by, all = counts(flCaller{"memberA", h.memberA, false}, "&count=capped")
	if by["aspm"] != 0 || by["infra"] != 2 || all.Total != 2 {
		t.Errorf("limited person's counts = %v, total %d; want infra 2 only", by, all.Total)
	}
}

// Any other count value is refused, never answered as if it were understood.
func TestFindingListCountParam_DB(t *testing.T) {
	h := newGroupScopeHarness(t)
	owner := flCaller{"owner", h.owner, true}
	for _, v := range []string{"fast", "", "capped&count=exact"} {
		status, _, body := h.listFindingsPath(t, owner, "/api/v1/findings?count="+v)
		if status != http.StatusBadRequest || !strings.Contains(body, "INVALID_FILTER") || !strings.Contains(body, "count") {
			t.Errorf("count=%s: %d %.300s; want 400 INVALID_FILTER naming count", v, status, body)
		}
	}
}
