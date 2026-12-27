package ingest

import (
	"slices"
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

// Every CI runner that can still report (CTIS 2.0, runner 0.4.0 and later)
// sends the one technique of the job, so running a failed job again clears
// its failure. A file of a tool that names none, several or an unknown
// technique says nothing.
func TestReportStatesTechnique_CIRunner(t *testing.T) {
	for technique, source := range map[ctis.Technique]string{
		ctis.TechniqueSAST: "sast", ctis.TechniqueSCA: "sca", ctis.TechniqueSecret: "secret",
		ctis.TechniqueIaC: "iac", ctis.TechniqueContainer: "container",
	} {
		r := &ctis.Report{Tool: &ctis.Tool{Name: "trivy", Techniques: []ctis.Technique{technique}}}
		if !ReportStatesTechnique(r) || !slices.Equal(ReportFindingSources(r), []string{source}) {
			t.Errorf("%s: stated %v sources %v", technique, ReportStatesTechnique(r), ReportFindingSources(r))
		}
	}
	for name, techniques := range map[string][]ctis.Technique{
		"none": nil, "two": {ctis.TechniqueSCA, ctis.TechniqueIaC}, "unknown": {"crystal"},
	} {
		if ReportStatesTechnique(&ctis.Report{Tool: &ctis.Tool{Name: "trivy", Techniques: techniques}}) {
			t.Errorf("%s states a technique", name)
		}
	}
}
