package routes

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
)

// Which failure a passed compliance check closes (docs/architecture/
// finding-import.md): only one of its own benchmark, and never one the same
// upload reports as failed.

type passCheck struct{ benchmark, result string }

// passFile is a scan file of one host with results of control 1.1.
func passFile(at time.Time, checks ...passCheck) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<?xml version="1.0"?><NessusClientData_v2 xmlns:cm="http://www.nessus.org/cm"><Policy><policyName>p</policyName><Preferences><ServerPreferences><preference><name>plugin_set</name><value>%s</value></preference></ServerPreferences></Preferences>
<FamilySelection><FamilyItem><FamilyName>Policy Compliance</FamilyName><Status>enabled</Status></FamilyItem></FamilySelection></Policy><Report name="r"><ReportHost name="192.0.2.99"><HostProperties><tag name="host-ip">192.0.2.99</tag><tag name="Credentialed_Scan">true</tag><tag name="HOST_START_TIMESTAMP">%d</tag><tag name="HOST_END_TIMESTAMP">%d</tag></HostProperties>`,
		nsPlugins, at.Add(-time.Hour).Unix(), at.Unix())
	for _, c := range checks {
		name := ""
		if c.benchmark != "" {
			name = `<cm:compliance-benchmark-name>` + c.benchmark + `</cm:compliance-benchmark-name>`
		}
		fmt.Fprintf(&b, `<ReportItem port="0" svc_name="general" protocol="tcp" severity="2" pluginID="21157" pluginName="Compliance Checks" pluginFamily="Policy Compliance"><description>Example check.</description>
<cm:compliance-check-name>1.1 Example</cm:compliance-check-name><cm:compliance-check-id>1.1</cm:compliance-check-id>%s<cm:compliance-result>%s</cm:compliance-result></ReportItem>`, name, c.result)
	}
	return b.String() + `</ReportHost></Report></NessusClientData_v2>`
}

func (ih *importHarness) complianceStatus(t *testing.T) string {
	t.Helper()
	var got string
	if err := ih.db.QueryRowContext(context.Background(), `SELECT COALESCE(string_agg(status, ','), 'none') FROM findings
		WHERE tenant_id = $1 AND finding_type = 'compliance'`, ih.tenantID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestCompliancePass_ClosesOnlyItsOwnBenchmark_DB(t *testing.T) {
	const osB, dbB = "Example Linux Benchmark", "Example Database Benchmark"
	fail := func(b string) passCheck { return passCheck{b, "FAILED"} }
	pass := func(b string) passCheck { return passCheck{b, "PASSED"} }
	for name, c := range map[string]struct {
		uploads [][]passCheck
		want    string
	}{
		"one file, the other benchmark passes":                 {[][]passCheck{{fail(osB), pass(dbB)}}, "new"},
		"one file, the pass is listed first":                   {[][]passCheck{{pass(dbB), fail(osB)}}, "new"},
		"one file, the same check fails and passes":            {[][]passCheck{{fail(osB), pass(osB)}}, "new"},
		"one file, the same check passes and fails":            {[][]passCheck{{pass(osB), fail(osB)}}, "new"},
		"fails and passes in one file, the other passes later": {[][]passCheck{{pass(osB), fail(osB)}, {pass(dbB)}}, "new"},
		"later file, the other benchmark passes":               {[][]passCheck{{fail(osB)}, {pass(dbB)}}, "new"},
		"later file, both pass":                                {[][]passCheck{{fail(osB)}, {pass(dbB), pass(osB)}}, "resolved"},
		"later file, the same benchmark passes":                {[][]passCheck{{fail(osB)}, {pass(osB)}}, "resolved"},
		"later file, the name is written otherwise":            {[][]passCheck{{fail(osB)}, {pass("example linux  benchmark")}}, "resolved"},
		"later file, the pass names no benchmark":              {[][]passCheck{{fail(osB)}, {pass("")}}, "new"},
		"the failure names no benchmark":                       {[][]passCheck{{fail("")}, {pass(osB)}}, "new"},
		"neither names a benchmark":                            {[][]passCheck{{fail("")}, {pass("")}}, "new"},
		"both failed, one passes later":                        {[][]passCheck{{fail(osB)}, {fail(dbB)}, {pass(dbB)}}, "new"},
		"both failed, the other passes later":                  {[][]passCheck{{fail(osB)}, {fail(dbB)}, {pass(osB)}}, "new"},
		"both failed, they pass one by one":                    {[][]passCheck{{fail(osB)}, {fail(dbB)}, {pass(osB)}, {pass(dbB)}}, "resolved"},
		"both failed, they pass one by one, other order":       {[][]passCheck{{fail(osB)}, {fail(dbB)}, {pass(dbB)}, {pass(osB)}}, "resolved"},
		"both failed, one cannot run, the other passes":        {[][]passCheck{{fail(osB)}, {fail(dbB)}, {{osB, "ERROR"}}, {pass(dbB)}}, "new"},
		"the failed one cannot run, the other passes":          {[][]passCheck{{fail(osB)}, {{osB, "ERROR"}}, {pass(dbB)}}, "new"},
		"the other cannot run, the failed one passes":          {[][]passCheck{{fail(osB)}, {{dbB, "ERROR"}}, {pass(osB)}}, "resolved"},
		// A version in the name makes it another benchmark: the old version is
		// never reported as passed, so its failure keeps the finding open.
		"new version in the name passes":             {[][]passCheck{{fail(osB + " v1.0.0")}, {pass(osB + " v2.0.0")}}, "new"},
		"new version in the name fails, then passes": {[][]passCheck{{fail(osB + " v1.0.0")}, {fail(osB + " v2.0.0")}, {pass(osB + " v2.0.0")}}, "new"},
		"both failed, both pass later":               {[][]passCheck{{fail(osB)}, {fail(dbB)}, {pass(osB), pass(dbB)}}, "resolved"},
	} {
		t.Run(name, func(t *testing.T) {
			ih := newImportHarness(t, ingest.SourceResolveDryRun)
			for i, u := range c.uploads {
				ih.nsUpload(t, "", true, passFile(nsT1.Add(time.Duration(i)*time.Hour), u...))
			}
			if got := ih.complianceStatus(t); got != c.want {
				t.Fatalf("the failure is %s, want %s", got, c.want)
			}
		})
	}
}

// Without a recorded result nobody knows what else failed: nothing closes.
func TestCompliancePass_NoRecordedResultClosesNothing_DB(t *testing.T) {
	const osB, dbB = "Example Linux Benchmark", "Example Database Benchmark"
	ih := newImportHarness(t, ingest.SourceResolveDryRun)
	ih.ingest.SetComplianceCheckRecorder(nil)
	for i, c := range []passCheck{{osB, "FAILED"}, {dbB, "FAILED"}, {dbB, "PASSED"}} {
		ih.nsUpload(t, "", true, passFile(nsT1.Add(time.Duration(i)*time.Hour), c))
	}
	if got := ih.complianceStatus(t); got != "new" {
		t.Fatalf("the failure is %s, want new", got)
	}
}

// A failure stored before results were recorded closes when its benchmark
// passes: the pass is recorded with the same upload.
func TestCompliancePass_FailureFromBeforeTheRecording_DB(t *testing.T) {
	const osB, dbB = "Example Linux Benchmark", "Example Database Benchmark"
	for name, c := range map[string]struct {
		later []passCheck
		want  string
	}{
		"its benchmark passes":                    {[]passCheck{{osB, "PASSED"}}, "resolved"},
		"another benchmark passes":                {[]passCheck{{dbB, "PASSED"}}, "new"},
		"another benchmark fails, its own passes": {[]passCheck{{dbB, "FAILED"}, {osB, "PASSED"}}, "new"},
		"another benchmark passes, then its own":  {[]passCheck{{dbB, "PASSED"}, {osB, "PASSED"}}, "resolved"},
	} {
		t.Run(name, func(t *testing.T) {
			ih := newImportHarness(t, ingest.SourceResolveDryRun)
			ih.ingest.SetComplianceCheckRecorder(nil)
			ih.nsUpload(t, "", true, passFile(nsT1, passCheck{osB, "FAILED"}))
			ih.ingest.SetComplianceCheckRecorder(postgres.NewComplianceCheckRepository(&postgres.DB{DB: ih.db}))
			for i, ck := range c.later {
				ih.nsUpload(t, "", true, passFile(nsT1.Add(time.Duration(i+1)*time.Hour), ck))
			}
			if got := ih.complianceStatus(t); got != c.want {
				t.Fatalf("the failure is %s, want %s", got, c.want)
			}
		})
	}
}

// The failure and the pass are in two files of one upload.
func TestCompliancePass_FailedWinsInOneUpload_DB(t *testing.T) {
	const b = "Example Linux Benchmark"
	failed, passed := passFile(nsT1, passCheck{b, "FAILED"}), passFile(nsT2, passCheck{b, "PASSED"})
	for name, files := range map[string][]string{"failed first": {failed, passed}, "passed first": {passed, failed}} {
		t.Run(name, func(t *testing.T) {
			ih := newImportHarness(t, ingest.SourceResolveDryRun)
			ih.nsUpload(t, "", true, files...)
			if got := ih.complianceStatus(t); got != "new" {
				t.Fatalf("the failure is %s, want new", got)
			}
		})
	}
}

// A pass of another benchmark is counted as kept, so the receipt adds up.
func TestCompliancePass_KeptIsOnTheReceipt_DB(t *testing.T) {
	ih := newImportHarness(t, ingest.SourceResolveDryRun)
	ih.nsUpload(t, "", true, passFile(nsT1, passCheck{"Example Linux Benchmark", "FAILED"}))
	r := ih.nsUpload(t, "", true, passFile(nsT2, passCheck{"Example Database Benchmark", "PASSED"}))
	wantClosing(t, r, 1, nil, map[string]int{"guard": 1})
}
