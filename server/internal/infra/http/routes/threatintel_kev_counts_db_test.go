package routes

// The threat-intel page's KEV numbers open the findings list: "Known
// exploited" opens is_in_kev=true, "past due" kev_past_due=true and the
// ransomware split kev_ransomware=true. Each count must select the same
// findings as the list it opens (a count of N that opens a list of M was a
// reported defect class), so the count follows the finding's KEV flag and
// the filters' own catalog rules.

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
)

func TestThreatIntelKEVCounts_MatchFindingsFilters(t *testing.T) {
	h := newGroupScopeHarness(t)
	// FA: KEV, CISA due date passed, ransomware. FB: KEV, due next year,
	// ransomware unknown. FB2: its CVE is in the catalog but the finding is
	// not flagged (the sync has not reached it): neither the list nor the
	// count holds it.
	h.exec(`INSERT INTO kev_catalog (cve_id, vulnerability_name, date_added, due_date, known_ransomware_campaign_use)
		VALUES ($1, 'IT', CURRENT_DATE - 400, CURRENT_DATE - 30, 'Known'),
		       ($2, 'IT', CURRENT_DATE, CURRENT_DATE + 365, 'Unknown'),
		       ($3, 'IT', CURRENT_DATE, CURRENT_DATE - 1, 'Known')
		ON CONFLICT (cve_id) DO NOTHING`, h.cveA, h.cveB, h.cveB2)
	t.Cleanup(func() {
		h.exec(`DELETE FROM kev_catalog WHERE cve_id = ANY(ARRAY[$1, $2, $3])`, h.cveA, h.cveB, h.cveB2)
	})
	h.exec(`UPDATE findings SET is_in_kev = (id = ANY(ARRAY[$1::uuid, $2::uuid])) WHERE tenant_id = $3`,
		h.findingA.String(), h.findingB.String(), h.tenant.String())

	admin := flCaller{"owner", h.owner, true}
	list := func(q string) []string {
		ids, _, _ := h.listIDs(t, admin, q)
		sort.Strings(ids)
		return ids
	}
	both := []string{h.findingA.String(), h.findingB.String()}
	sort.Strings(both)
	if got := list("is_in_kev=true"); strings.Join(got, ",") != strings.Join(both, ",") {
		t.Fatalf("is_in_kev=true = %v, want %v", got, both)
	}
	if got := list("kev_past_due=true"); strings.Join(got, ",") != h.findingA.String() {
		t.Errorf("kev_past_due=true = %v, want [FA]", got)
	}
	if got := list("kev_past_due=false&is_in_kev=true"); strings.Join(got, ",") != h.findingB.String() {
		t.Errorf("kev_past_due=false&is_in_kev=true = %v, want [FB]", got)
	}

	repo := postgres.NewThreatIntelRepository(&postgres.DB{DB: h.db})
	c, err := repo.KEV().CountTenantOpenKEV(context.Background(), h.tenant, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, chk := range []struct {
		name  string
		count int64
		query string
	}{
		{"open", c.Open, "is_in_kev=true"},
		{"past due", c.PastDue, "kev_past_due=true"},
		{"ransomware", c.Ransomware, "kev_ransomware=true"},
	} {
		if n := int64(len(list(chk.query))); chk.count != n {
			t.Errorf("%s count = %d, the list it opens (%s) has %d", chk.name, chk.count, chk.query, n)
		}
	}
}
