package ticketing

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestTicket_LinkBesideASecret(t *testing.T) {
	finding := func(text string) *vulnerability.Finding {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityHigh, "m")
		if err != nil {
			t.Fatal(err)
		}
		f.SetTitle("title")
		f.SetDescription(text)
		return f
	}
	linksample.Check(t, func(text string) string { return buildIssueBody(finding(text), DataFlowSection{}) })
	linksample.Check(t, func(text string) string {
		f := finding("d")
		f.SetTitle(text)
		return issueTitle(f, "asset")
	})
	linksample.Check(t, maskText)
}
