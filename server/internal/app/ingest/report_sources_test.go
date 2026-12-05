package ingest

import (
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"
)

// The sources a CI run records per tool: the report's own (a full report
// with no finding still says what it scanned) and each finding's.
func TestReportFindingSources(t *testing.T) {
	iac := &ctis.Report{Tool: &ctis.Tool{Name: "trivy", Techniques: []ctis.Technique{ctis.TechniqueIaC}}}
	if got := strings.Join(ReportFindingSources(iac), ","); got != "iac" {
		t.Fatalf("empty iac report: %q", got)
	}
	sca := &ctis.Report{Tool: &ctis.Tool{Name: "trivy", Techniques: []ctis.Technique{ctis.TechniqueSCA}},
		Findings: []ctis.Finding{{Type: ctis.FindingTypeVulnerability}, {Type: ctis.FindingTypeMisconfiguration}}}
	if got := strings.Join(ReportFindingSources(sca), ","); got != "iac,sca" {
		t.Fatalf("sca report with a misconfiguration: %q", got)
	}
	if got := strings.Join(ReportFindingSources(&ctis.Report{}), ","); got != "external" {
		t.Fatalf("no tool: %q", got)
	}
	if ReportFindingSources(nil) != nil {
		t.Fatal("nil report")
	}
}
