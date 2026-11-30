package ingest

import (
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A SAST finding's code (the producer read it from the scanned tree) is
// stored: the snippet, the lines around it and the line they start at.
func TestSetFindingLocationFields_KeepsSnippetAndContext(t *testing.T) {
	p := &FindingProcessor{}
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSAST, "semgrep",
		vulnerability.SeverityHigh, "msg")
	if err != nil {
		t.Fatal(err)
	}
	cf := &ctis.Finding{Type: ctis.FindingTypeWeakness, RuleID: "r", Location: &ctis.FindingLocation{
		Path: "src/Account.java", StartLine: 54, EndLine: 54,
		Snippet:          `st.executeQuery("SELECT 1 WHERE id = '" + id + "'");`,
		ContextSnippet:   "// 49\n// 50\n// 51\n// 52\n// 53\nst.executeQuery(\"SELECT 1 WHERE id = '\" + id + \"'\");\n// 55",
		ContextStartLine: 49,
	}}
	p.setFindingLocationFields(f, cf, &ctis.Report{})
	if f.Snippet() != cf.Location.Snippet || f.ContextSnippet() != cf.Location.ContextSnippet || f.ContextStartLine() != 49 {
		t.Fatalf("stored %q / %q from %d", f.Snippet(), f.ContextSnippet(), f.ContextStartLine())
	}
}

// Each data flow step keeps the lines around it.
func TestMapCTISDataFlowToDomain_StepContext(t *testing.T) {
	df := mapCTISDataFlowToDomain(&ctis.DataFlow{
		Sources: []ctis.DataFlowLocation{{Path: "routes/report.js", Line: 19, Column: 15, EndColumn: 24, Content: "req.query",
			ContextSnippet: "// 14\n  const sql = q + req.query.id;", ContextStartLine: 14}},
		Sinks: []ctis.DataFlowLocation{{Path: "db/run.js", Line: 20, Content: "sql", Index: 1}},
	})
	if len(df.Steps) != 2 {
		t.Fatalf("steps %+v", df.Steps)
	}
	src := df.Steps[0].Location
	if src.ContextStartLine != 14 || !strings.Contains(src.ContextSnippet, "req.query.id") || src.StartColumn != 15 || src.EndColumn != 24 {
		t.Fatalf("source %+v", src)
	}
	if sink := df.Steps[1].Location; sink.ContextSnippet != "" || sink.ContextStartLine != 0 {
		t.Fatalf("sink without context got one: %+v", sink)
	}
	tr, ok := vulnerability.NewFindingTrace("fp", "", []vulnerability.DataFlow{df})
	if !ok || tr.Flows[0].Steps[0].Location.ContextStartLine != 14 {
		t.Fatalf("stored trace lost the context: %+v", tr)
	}
}

// SECURITY: a credential on a quoted code line is masked at the receiver
// for any producer, and the finding keeps the key the unmasked code gave.
func TestRedactReportSecrets_CodeCredentialsMaskedKeyKept(t *testing.T) {
	const pw = "Pr0d-Db-Passw0rd-Value"
	line := `conn = connect(password="` + pw + `")`
	rep := &ctis.Report{Tool: &ctis.Tool{Name: "semgrep"}, Findings: []ctis.Finding{{
		Type: ctis.FindingTypeWeakness, RuleID: "hardcoded-password",
		Location:         &ctis.FindingLocation{Path: "app/db.py", StartLine: 3, Snippet: line, ContextSnippet: "import db\n" + line},
		RelatedLocations: []*ctis.FindingLocation{{Path: "app/cfg.py", Snippet: line}},
		DataFlow:         &ctis.DataFlow{Sinks: []ctis.DataFlowLocation{{Path: "app/db.py", Line: 3, Content: line, ContextSnippet: line, ContextStartLine: 1}}},
	}}}
	before := vulnerability.SASTSnippetHash(sastInput("asset", &rep.Findings[0], 0))
	redactReportSecrets(rep)
	f := rep.Findings[0]
	for name, s := range map[string]string{
		"snippet": f.Location.Snippet, "context": f.Location.ContextSnippet, "related": f.RelatedLocations[0].Snippet,
		"step": f.DataFlow.Sinks[0].Content, "step context": f.DataFlow.Sinks[0].ContextSnippet,
	} {
		if strings.Contains(s, pw) {
			t.Errorf("%s keeps the credential: %q", name, s)
		}
	}
	if after := vulnerability.SASTSnippetHash(sastInput("asset", &f, 0)); after != before {
		t.Fatalf("masking re-keyed the finding: %s -> %s", before, after)
	}
}

// A producer's hash already sent is kept; a code finding without
// credentials is not changed at all.
func TestRedactReportSecrets_CodeWithoutCredentialsUnchanged(t *testing.T) {
	rep := &ctis.Report{Tool: &ctis.Tool{Name: "opengrep"}, Findings: []ctis.Finding{{
		Type: ctis.FindingTypeWeakness, RuleID: "r",
		Location:            &ctis.FindingLocation{Path: "a.go", StartLine: 1, Snippet: "exec(cmd)", ContextSnippet: "a()\nexec(cmd)"},
		PartialFingerprints: map[string]string{partialSnippetHash: "0123456789abcdef0123456789abcdef"},
	}}}
	redactReportSecrets(rep)
	f := rep.Findings[0]
	if f.Location.Snippet != "exec(cmd)" || f.Location.ContextSnippet != "a()\nexec(cmd)" || f.PartialFingerprints[partialSnippetHash] != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("changed: %+v %v", f.Location, f.PartialFingerprints)
	}
}
