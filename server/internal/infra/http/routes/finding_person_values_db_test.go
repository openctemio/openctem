package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// What a person set on a finding survives the next report
// (docs/specs/person-values-survive-scan.md): set through the real classify
// route, then reported again on both write paths, the enrichment of a stored
// finding and the insert that meets one.

type pvValues struct {
	cve, vector, title string
	cvss               *float64
	cwes, owasp        []string
}

func (h *gsHarness) pvRead(id shared.ID) pvValues {
	h.t.Helper()
	var v pvValues
	if err := h.db.QueryRowContext(h.t.Context(), `SELECT COALESCE(cve_id, ''), COALESCE(cvss_vector, ''), COALESCE(title, ''), cvss_score,
		COALESCE(cwe_ids, '{}'), COALESCE(owasp_ids, '{}') FROM findings WHERE id = $1`, id.String()).
		Scan(&v.cve, &v.vector, &v.title, &v.cvss, pq.Array(&v.cwes), pq.Array(&v.owasp)); err != nil {
		h.t.Fatal(err)
	}
	return v
}

func (v pvValues) score() float64 {
	if v.cvss == nil {
		return 0
	}
	return *v.cvss
}

// pvStart gives the finding the values a scanner reported first.
func (h *gsHarness) pvStart(id shared.ID) {
	h.t.Helper()
	h.exec(`UPDATE findings SET finding_type = 'vulnerability', source = 'va', ingest_channel = 'scanner', cve_id = 'CVE-2024-1111',
		cvss_score = 7.0, cvss_vector = 'CVSS:3.1/AV:N', cwe_ids = '{CWE-79,CWE-200}', owasp_ids = '{A03:2021}',
		is_in_kev = false, priority_class = NULL, severity = 'medium', title = 'scanner title' WHERE id = $1`, id.String())
}

// pvReport reports the finding again: over the enrichment, or over the
// insert that meets the stored row.
func (h *gsHarness) pvReport(id shared.ID, insert bool, cve string, cvss float64, vector string, cwes, owasp []string) {
	h.t.Helper()
	ctx := context.Background()
	var tenant, asset, tool, fp string
	if err := h.db.QueryRowContext(h.t.Context(), `SELECT tenant_id, asset_id, tool_name, fingerprint FROM findings WHERE id = $1`, id.String()).
		Scan(&tenant, &asset, &tool, &fp); err != nil {
		h.t.Fatal(err)
	}
	tid, aid := shared.MustIDFromString(tenant), shared.MustIDFromString(asset)
	f, err := vulnerability.NewFinding(tid, aid, vulnerability.FindingSourceVA, tool, vulnerability.SeverityMedium, "reported again")
	if err != nil {
		h.t.Fatal(err)
	}
	f.SetFingerprint(fp)
	f.SetTitle("title of the report")
	if err := f.SetClassification(cve, &cvss, vector, cwes, owasp); err != nil {
		h.t.Fatal(err)
	}
	repo := postgres.NewFindingRepository(&postgres.DB{DB: h.db})
	if insert {
		res, err := repo.CreateBatchWithResult(ctx, []*vulnerability.Finding{f})
		if err != nil || res.Updated != 1 {
			h.t.Fatalf("insert that meets the stored finding: %+v, %v", res, err)
		}
		return
	}
	if n, err := repo.EnrichBatchByFingerprints(ctx, tid, []*vulnerability.Finding{f}, "scan-again"); err != nil || n != 1 {
		h.t.Fatalf("enrich: %d, %v", n, err)
	}
}

// pvForgetMark leaves an edit as one made before marks existed: only its
// timeline entry tells of it.
func (h *gsHarness) pvForgetMark(id shared.ID) {
	h.t.Helper()
	if h.countRows(`SELECT COUNT(*) FROM information_schema.columns WHERE table_name = 'findings' AND column_name = 'detail_origins'`) == 1 {
		h.exec(`UPDATE findings SET detail_origins = NULL WHERE id = $1`, id.String())
	}
}

func (h *gsHarness) pvClassify(id shared.ID, body map[string]any) {
	h.t.Helper()
	if code, out := h.classify(h.memberA, id, true, body); code != http.StatusOK {
		h.t.Fatalf("classify: %d %s", code, out)
	}
}

func pvPaths(t *testing.T, run func(t *testing.T, insert, older bool)) {
	for _, insert := range []bool{false, true} {
		for _, older := range []bool{false, true} {
			name := map[bool]string{false: "enrich", true: "insert"}[insert] + map[bool]string{false: "/marked", true: "/older edit"}[older]
			t.Run(name, func(t *testing.T) { run(t, insert, older) })
		}
	}
}

func TestPersonValues_ScoreStays_DB(t *testing.T) {
	pvPaths(t, func(t *testing.T, insert, older bool) {
		h := newGroupScopeHarness(t)
		h.classifyFixture()
		h.pvStart(h.findingA)
		h.pvClassify(h.findingA, map[string]any{"cve_id": "CVE-2024-1111", "cvss_score": 5.0, "cvss_vector": "CVSS:3.1/AV:L"})
		if older {
			h.pvForgetMark(h.findingA)
		}
		for range 2 {
			h.pvReport(h.findingA, insert, "CVE-2024-1111", 9.8, "CVSS:3.1/AV:N/AC:L", []string{"CWE-79"}, nil)
		}
		if v := h.pvRead(h.findingA); v.score() != 5.0 || v.vector != "CVSS:3.1/AV:L" {
			t.Fatalf("score %v %q, want the person's 5.0 CVSS:3.1/AV:L", v.score(), v.vector)
		}
	})
}

func TestPersonValues_EmptiedCVEStaysEmpty_DB(t *testing.T) {
	pvPaths(t, func(t *testing.T, insert, older bool) {
		h := newGroupScopeHarness(t)
		h.classifyFixture()
		h.pvStart(h.findingA)
		h.pvClassify(h.findingA, map[string]any{"cve_id": "", "cvss_score": 7.0, "cvss_vector": "CVSS:3.1/AV:N"})
		if older {
			h.pvForgetMark(h.findingA)
		}
		h.pvReport(h.findingA, insert, "CVE-2024-1111", 7.0, "CVSS:3.1/AV:N", nil, nil)
		if v := h.pvRead(h.findingA); v.cve != "" {
			t.Fatalf("cve %q came back after a person removed it", v.cve)
		}
	})
}

func TestPersonValues_RemovedWeaknessStaysAway_DB(t *testing.T) {
	pvPaths(t, func(t *testing.T, insert, older bool) {
		h := newGroupScopeHarness(t)
		h.classifyFixture()
		h.pvStart(h.findingA)
		h.pvClassify(h.findingA, map[string]any{"cve_id": "CVE-2024-1111", "cvss_score": 7.0, "cvss_vector": "CVSS:3.1/AV:N",
			"cwe_ids": []string{"CWE-200", "CWE-352"}, "owasp_ids": []string{"A01:2021"}})
		if older {
			h.pvForgetMark(h.findingA)
		}
		h.pvReport(h.findingA, insert, "CVE-2024-1111", 7.0, "CVSS:3.1/AV:N", []string{"CWE-79", "CWE-200"}, []string{"A03:2021"})
		v := h.pvRead(h.findingA)
		slices.Sort(v.cwes)
		if !slices.Equal(v.cwes, []string{"CWE-200", "CWE-352"}) || !slices.Equal(v.owasp, []string{"A01:2021"}) {
			t.Fatalf("cwes %v owasp %v, want the person's [CWE-200 CWE-352] [A01:2021]", v.cwes, v.owasp)
		}
	})
}

// A weakness nobody removed is still added beside a person's edit.
func TestPersonValues_NewWeaknessIsAdded_DB(t *testing.T) {
	for _, insert := range []bool{false, true} {
		h := newGroupScopeHarness(t)
		h.classifyFixture()
		h.pvStart(h.findingA)
		h.pvClassify(h.findingA, map[string]any{"cve_id": "CVE-2024-1111", "cvss_score": 7.0, "cvss_vector": "CVSS:3.1/AV:N",
			"cwe_ids": []string{"CWE-200"}})
		h.pvReport(h.findingA, insert, "CVE-2024-1111", 7.0, "CVSS:3.1/AV:N", []string{"CWE-79", "CWE-89"}, nil)
		if v := h.pvRead(h.findingA); !slices.Equal(v.cwes, []string{"CWE-200", "CWE-89"}) || !slices.Equal(v.owasp, []string{"A03:2021"}) {
			t.Fatalf("insert=%v: cwes %v owasp %v, want [CWE-200 CWE-89] [A03:2021]", insert, v.cwes, v.owasp)
		}
	}
}

// A person's entry on the timeline protects only the value it set: a score
// that a report replaced since is the scanner's.
func TestPersonValues_OlderEditAlreadyReplaced_DB(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.classifyFixture()
	h.pvStart(h.findingA)
	h.pvClassify(h.findingA, map[string]any{"cve_id": "CVE-2024-1111", "cvss_score": 5.0, "cvss_vector": "CVSS:3.1/AV:L"})
	h.pvForgetMark(h.findingA)
	h.exec(`UPDATE findings SET cvss_score = 7.0, cvss_vector = 'CVSS:3.1/AV:N' WHERE id = $1`, h.findingA.String())
	h.pvReport(h.findingA, false, "CVE-2024-1111", 9.8, "CVSS:3.1/AV:N/AC:L", nil, nil)
	if v := h.pvRead(h.findingA); v.score() != 9.8 {
		t.Fatalf("score %v, want the scanner's 9.8", v.score())
	}
}

func (h *gsHarness) pvReplacements(id shared.ID) []map[string]any {
	h.t.Helper()
	rows, err := h.db.QueryContext(h.t.Context(), `SELECT changes FROM finding_activities WHERE finding_id = $1 AND activity_type = 'metadata_updated'
		AND actor_type = 'scanner' ORDER BY created_at`, id.String())
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var raw []byte
		m := map[string]any{}
		if err := rows.Scan(&raw); err != nil {
			h.t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		h.t.Fatal(err)
	}
	return out
}

func TestPersonValues_FirstReplacementIsOnTheTimeline_DB(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.classifyFixture()
	h.pvStart(h.findingA)
	h.exec(`UPDATE findings SET cvss_score = 5.0 WHERE id = $1`, h.findingA.String())
	h.pvReport(h.findingA, false, "CVE-2024-1111", 5.0, "CVSS:3.1/AV:N", nil, nil)
	if got := h.pvReplacements(h.findingA); len(got) != 0 {
		t.Fatalf("an unchanged score left %v", got)
	}
	h.pvReport(h.findingA, false, "CVE-2024-1111", 7.0, "CVSS:3.1/AV:N", nil, nil)
	h.pvReport(h.findingA, false, "CVE-2024-1111", 9.8, "CVSS:3.1/AV:N", nil, nil)
	got := h.pvReplacements(h.findingA)
	if len(got) != 1 || got[0]["old_cvss_score"] != 5.0 || got[0]["new_cvss_score"] != 7.0 {
		t.Fatalf("entries %v, want one from 5 to 7", got)
	}
	if v := h.pvRead(h.findingA); v.score() != 9.8 {
		t.Fatalf("score %v, want 9.8", v.score())
	}
}

// A finding a person entered keeps its text and score, whichever tool name
// it was entered with; an empty field is still filled.
func TestPersonValues_EnteredByAPerson_DB(t *testing.T) {
	for _, insert := range []bool{false, true} {
		for _, how := range []string{`source = 'manual'`, `source = 'va', ingest_channel = 'manual'`} {
			h := newGroupScopeHarness(t)
			h.pvStart(h.findingA)
			h.exec(`UPDATE findings SET `+how+`, title = 'written by a person', cve_id = NULL WHERE id = $1`, h.findingA.String())
			h.pvReport(h.findingA, insert, "CVE-2024-1111", 9.8, "CVSS:3.1/AV:N/AC:L", nil, nil)
			if v := h.pvRead(h.findingA); v.title != "written by a person" || v.score() != 7.0 || v.cve != "CVE-2024-1111" {
				t.Fatalf("insert=%v %s: %+v score %v, want the person's title and 7.0, and the CVE filled", insert, how, v, v.score())
			}
		}
	}
}

func TestPersonValues_FixGuidanceIsOnTheTimeline_DB(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.classifyFixture()
	path := "/api/v1/findings/" + h.findingA.String() + "/remediation"
	perms := []string{permission.FindingsRead.String(), permission.FindingsWrite.String()}
	send := func(method, p string, body map[string]any) {
		t.Helper()
		if code, out := h.doPerms(h.memberA, perms, method, p, body); code >= 300 {
			t.Fatalf("%s: %d %s", p, code, out)
		}
	}
	send(http.MethodPatch, path, map[string]any{"preferred_fix": "old way"})
	send(http.MethodPatch, path, map[string]any{"preferred_fix": "new way"})
	send(http.MethodPatch, path, map[string]any{"preferred_fix": "new way"}) // no change, no entry
	send(http.MethodPost, path+"/steps", map[string]any{"step": "restart it"})
	n := func(cond string) int {
		return h.countRows(`SELECT COUNT(*) FROM finding_activities WHERE finding_id = $1 AND activity_type = 'remediation_updated'
			AND actor_type = 'user' AND actor_id = $2 AND `+cond, h.findingA.String(), h.memberA.String())
	}
	if n(`true`) != 3 || n(`changes->>'old_preferred_fix' = 'old way' AND changes->>'new_preferred_fix' = 'new way'`) != 1 ||
		n(`changes->>'added_step' = 'restart it'`) != 1 {
		t.Fatalf("fix guidance entries: %d, want two edits with old and new text and one step", n(`true`))
	}
}

// Another organization's finding with the same key is neither read nor changed.
func TestPersonValues_OtherOrganizationUntouched_DB(t *testing.T) {
	h := newGroupScopeHarness(t)
	h.classifyFixture()
	h.pvStart(h.findingA)
	other, twin, otherAsset := shared.NewID(), shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'pv other', $2)`, other.String(), "pv-"+other.String())
	t.Cleanup(func() { h.exec(`DELETE FROM tenants WHERE id = $1`, other.String()) })
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality, status) VALUES ($1, $2, 'pv.example.test', 'host', 'medium', 'active')`,
		otherAsset.String(), other.String())
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint, cvss_score)
		SELECT $1, $2, $3, 'va', tool_name, 'm', 'medium', 'new', fingerprint, 7.0 FROM findings WHERE id = $4`,
		twin.String(), other.String(), otherAsset.String(), h.findingA.String())
	// A person of organization A set 7.0 on A's finding; the twin has the same score and no such person.
	h.pvClassify(h.findingA, map[string]any{"cve_id": "CVE-2024-1111", "cvss_score": 6.0, "cvss_vector": "CVSS:3.1/AV:N"})
	h.pvClassify(h.findingA, map[string]any{"cve_id": "CVE-2024-1111", "cvss_score": 7.0, "cvss_vector": "CVSS:3.1/AV:N"})
	h.pvReport(twin, false, "CVE-2024-1111", 9.8, "CVSS:3.1/AV:N", nil, nil)
	if a, b := h.pvRead(h.findingA), h.pvRead(twin); a.score() != 7.0 || b.score() != 9.8 {
		t.Fatalf("scores %v and %v, want 7.0 (untouched) and 9.8", a.score(), b.score())
	}
}
