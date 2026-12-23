package ingest

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/ctis/v2"
	"github.com/openctemio/ctis/v2/importer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "github.com/openctemio/openctem/server/internal/app/ctisformats"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Two code scanners write a rule's text in different ways: Semgrep has a
// placeholder as short description and the rule id as name, CodeQL has a real
// short description and a message about the one place it found.
const (
	semgrepSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep OSS","rules":[{
		"id":"python.sql.string-format","name":"python.sql.string-format",
		"shortDescription":{"text":"Semgrep Finding: python.sql.string-format"},
		"fullDescription":{"text":"A query is built with string formatting, so a value from a request can change it."},
		"help":{"text":"Use a parameterized query. Fixed in driver 2.9.1 and later. Ask appsec@example.com."},
		"properties":{"tags":["security"]}}]}},
		"results":[{"ruleId":"python.sql.string-format","level":"error",
		"message":{"text":"The value of name goes into the query at orders.py. @LONG@"},
		"locations":[{"physicalLocation":{"artifactLocation":{"uri":"orders.py"},"region":{"startLine":7,"snippet":{"text":"db.execute(q % name)"}}}}]}]}]}`

	codeqlSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[{
		"id":"js/path-injection","name":"js/path-injection",
		"shortDescription":{"text":"Uncontrolled data used in path expression"},
		"fullDescription":{"text":"Accessing paths influenced by users can allow an attacker to read unexpected files."},
		"help":{"text":"Normalize the path and check that it is below the root folder."}}]}},
		"results":[{"ruleId":"js/path-injection","ruleIndex":0,
		"message":{"text":"This path depends on a user-provided value. @LONG@"},
		"locations":[{"physicalLocation":{"artifactLocation":{"uri":"files.js"},"region":{"startLine":12,"snippet":{"text":"fs.readFile(p)"}}}}]}]}]}`
)

// longTail makes a message longer than the title column holds.
var longTail = strings.Repeat("It is read again two lines below. ", 30) + "END-OF-MESSAGE"

// storedFromSARIF is the finding an upload of doc stores: the steps of
// Service.Ingest that touch text, in their order.
func storedFromSARIF(t *testing.T, doc string) (*vulnerability.Finding, *ctis.Report) {
	t.Helper()
	doc = strings.ReplaceAll(doc, "@LONG@", longTail)
	res, err := importer.Parse(context.Background(), strings.NewReader(doc), importer.Options{ReportID: testReportID})
	require.NoError(t, err)
	report := res.Report
	require.Len(t, report.Findings, 1)
	require.Len(t, report.Rules, 1)
	require.NotEmpty(t, report.Rules[0].Help, "the converter keeps the rule's help")
	require.NotEmpty(t, report.Rules[0].FullDescription, "the converter keeps the long description")

	adoptCTIS2Members(report, false)
	redactReportSecrets(report)
	maskReportEmails(report)
	capReportText(report)

	p := NewFindingProcessor(&stubFindingRepository{}, nil, stubAssetRepoGetByID{}, logger.NewNop())
	asset, cf := shared.NewID(), &report.Findings[0]
	fp, base := generateFindingFingerprint(asset, cf, report.Tool)
	f, err := p.buildFinding(context.Background(), shared.NewID(), asset, nil, shared.NewID(), report, cf, fp, base, nil)
	require.NoError(t, err)
	return f, report
}

func TestSARIFImport_KeepsTheRuleText(t *testing.T) {
	for name, tc := range map[string]struct{ doc, short, full, help, message string }{
		"semgrep": {semgrepSARIF, "Semgrep Finding: python.sql.string-format", "A query is built with string formatting",
			"Use a parameterized query.", "The value of name goes into the query"},
		"codeql": {codeqlSARIF, "Uncontrolled data used in path expression", "Accessing paths influenced by users",
			"Normalize the path", "This path depends on a user-provided value."},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := storedFromSARIF(t, tc.doc)
			assert.Contains(t, f.Description(), tc.short)
			assert.Contains(t, f.Description(), tc.full, "the long description")
			assert.Contains(t, f.Message(), tc.message, "what the scanner says about this place")
			assert.Contains(t, f.Message(), "END-OF-MESSAGE", "the whole message")
			require.NotNil(t, f.Remediation())
			assert.Contains(t, f.Remediation().Recommendation, tc.help, "the rule's fix advice")
			assert.True(t, f.Remediation().FromRule, "the advice is the rule's, not about this one place")
		})
	}
}

// The rule's text goes through the same masking as the finding's own.
func TestSARIFImport_RuleTextIsMasked(t *testing.T) {
	f, _ := storedFromSARIF(t, semgrepSARIF)
	require.NotNil(t, f.Remediation())
	assert.NotContains(t, f.Remediation().Recommendation, "appsec@example.com")
	assert.Contains(t, f.Remediation().Recommendation, "***@example.com")
}

// More text never makes another finding of a stored one.
func TestSARIFImport_RuleTextIsNoIdentity(t *testing.T) {
	asset := shared.NewID()
	key := func(doc string) (string, string) {
		_, report := storedFromSARIF(t, doc)
		id, ok := identityV2(asset, &report.Findings[0], "", 0)
		require.True(t, ok)
		v1, _ := generateFindingFingerprint(asset, &report.Findings[0], report.Tool)
		return id.Fingerprint(), v1
	}
	v2, v1 := key(semgrepSARIF)
	otherV2, otherV1 := key(strings.NewReplacer("Use a parameterized query.", "Bind the values.",
		"A query is built", "The query is built").Replace(semgrepSARIF))
	assert.Equal(t, v2, otherV2)
	assert.Equal(t, v1, otherV1)
}

// A finding's own words win over the rule's.
func TestFillFromRules_OwnTextStays(t *testing.T) {
	r := &ctis.Report{
		Rules: []ctis.Rule{{ID: "r1", RuleID: "x", Name: "Rule", FullDescription: "full", Help: "rule help"}},
		Findings: []ctis.Finding{
			{RuleRef: "r1", RuleID: "x", Title: "Rule", Message: "own message", Description: "own text",
				Remediation: &ctis.Remediation{Recommendation: "own advice"}},
			{RuleRef: "r1", RuleID: "x", Title: "Rule", Description: "see full"},
			{RuleRef: "r1", RuleID: "x", Title: "Check it", Type: ctis.FindingTypeCompliance},
		},
	}
	fillFromRules(r)
	keepReportedMessage(r)
	own := r.Findings[0]
	assert.Equal(t, "own message", own.Message)
	assert.Equal(t, "own text", own.Description, "only the rule's short text is completed")
	assert.Equal(t, "own advice", own.Remediation.Recommendation)
	assert.False(t, adviceFromRule(r, &own))

	assert.Empty(t, r.Findings[1].Message, "the title is the rule's name: nothing would be lost")
	assert.True(t, adviceFromRule(r, &r.Findings[1]))
	assert.Empty(t, r.Findings[2].Message, "the message of a compliance check is its error")
}

// One long rule named by very many findings must not turn a small upload into
// gigabytes of stored text.
func TestFillFromRules_CopiedTextIsBounded(t *testing.T) {
	help := strings.Repeat("h", ctis.MaxRuleTextLen)
	r := &ctis.Report{Rules: []ctis.Rule{{ID: "r1", RuleID: "x", ShortDescription: "short", Help: help}}}
	n := maxCopiedRuleText/len(help) + 50
	for range n {
		r.Findings = append(r.Findings, ctis.Finding{RuleRef: "r1", RuleID: "x", Description: "short"})
	}
	fillFromRules(r)
	copied := 0
	for i := range r.Findings {
		if r.Findings[i].Remediation != nil {
			copied += len(r.Findings[i].Remediation.Recommendation)
		}
		require.Equal(t, "short", r.Findings[i].Description)
	}
	assert.Positive(t, copied)
	assert.LessOrEqual(t, copied, maxCopiedRuleText)
}
