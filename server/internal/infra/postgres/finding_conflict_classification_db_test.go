package postgres

import (
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Two reports that create one finding at once: the later one meets the row of
// the first and must merge into it as an enrichment would
// (docs/specs/person-values-survive-scan.md, R4).

type conflictReport struct {
	tool, cve   string
	cvss        *float64
	cwes, owasp []string
	advice      string
	ruleAdvice  bool
}

func (c conflictReport) finding(t *testing.T, tenantID, assetID shared.ID, fp string) *vulnerability.Finding {
	t.Helper()
	tool := c.tool
	if tool == "" {
		tool = "probe-tool"
	}
	f, err := vulnerability.NewFinding(tenantID, assetID, vulnerability.FindingSourceVA, tool, vulnerability.SeverityHigh, "probe message")
	if err != nil {
		t.Fatal(err)
	}
	f.SetFingerprint(fp)
	if err := f.SetClassification(c.cve, c.cvss, "", c.cwes, c.owasp); err != nil {
		t.Fatal(err)
	}
	if c.advice != "" {
		f.SetRemediation(&vulnerability.FindingRemediation{Recommendation: c.advice, FromRule: c.ruleAdvice})
	}
	return f
}

// raceReports stores first and second on two connections: second waits for
// first's uncommitted row and goes on once it commits.
func raceReports(t *testing.T, first, second conflictReport) (cve string, cvss float64, cwes, owasp []string, advice string) {
	t.Helper()
	db := openSLADB(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	repo := NewFindingRepository(&DB{DB: db})
	tenantID := seedTestTenant(ctx, t, db)
	assetID := seedTestAsset(ctx, t, db, tenantID)
	fp := "conflict-" + shared.NewID().String()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var holder int
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateInTx(ctx, tx, first.finding(t, tenantID, assetID, fp)); err != nil {
		t.Fatalf("first report: %v", err)
	}
	type outcome struct {
		res *vulnerability.BatchCreateResult
		err error
	}
	done := make(chan outcome, 1)
	late := second.finding(t, tenantID, assetID, fp)
	go func() {
		res, err := repo.CreateBatchWithResult(ctx, []*vulnerability.Finding{late})
		done <- outcome{res, err}
	}()
	for waiting := 0; waiting == 0; {
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, holder).Scan(&waiting); err != nil {
			t.Fatalf("the second report never waited for the first: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil || got.res.Updated != 1 || got.res.Created != 0 {
		t.Fatalf("second report: %+v, %v; want it to meet the first one's finding", got.res, got.err)
	}
	var score sql.NullFloat64
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(cve_id, ''), cvss_score, COALESCE(cwe_ids, '{}'), COALESCE(owasp_ids, '{}'),
		COALESCE(remediation->>'recommendation', '') FROM findings WHERE tenant_id = $1 AND fingerprint = $2`, tenantID.String(), fp).
		Scan(&cve, &score, pq.Array(&cwes), pq.Array(&owasp), &advice); err != nil {
		t.Fatal(err)
	}
	return cve, score.Float64, cwes, owasp, advice
}

func TestConflict_ClassificationMerges_DB(t *testing.T) {
	high, low := 9.8, 5.0
	first := conflictReport{cve: "CVE-2024-1111", cvss: &high, cwes: []string{"CWE-79"}, owasp: []string{"A03:2021"}}
	for name, tc := range map[string]struct {
		second conflictReport
		cwes   []string
	}{
		"other weakness": {conflictReport{cve: "CVE-2024-1111", cvss: &low, cwes: []string{"CWE-89"}}, []string{"CWE-79", "CWE-89"}},
		"no values":      {conflictReport{}, []string{"CWE-79"}},
		"other tool":     {conflictReport{tool: "second-tool", cvss: &low, cwes: []string{"CWE-79", "CWE-20"}}, []string{"CWE-79", "CWE-20"}},
	} {
		t.Run(name, func(t *testing.T) {
			cve, cvss, cwes, owasp, _ := raceReports(t, first, tc.second)
			if cve != "CVE-2024-1111" || cvss != 9.8 || !slices.Equal(cwes, tc.cwes) || !slices.Equal(owasp, []string{"A03:2021"}) {
				t.Fatalf("cve %q cvss %v cwes %v owasp %v; want CVE-2024-1111 9.8 %v [A03:2021]", cve, cvss, cwes, owasp, tc.cwes)
			}
		})
	}
}

// Advice about the place wins over the general text of a rule in both orders;
// a report without advice keeps what is stored.
func TestConflict_AdviceMerges_DB(t *testing.T) {
	place := conflictReport{advice: "quote the value in line 12"}
	rule := conflictReport{advice: "validate all input", ruleAdvice: true}
	for name, tc := range map[string][2]conflictReport{
		"place then rule": {place, rule},
		"rule then place": {rule, place},
		"then no advice":  {place, conflictReport{}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, _, _, advice := raceReports(t, tc[0], tc[1]); advice != place.advice {
				t.Fatalf("advice %q, want %q", advice, place.advice)
			}
		})
	}
}
