package ingest

import (
	"testing"

	"github.com/openctemio/ctis/v2"
	"github.com/stretchr/testify/assert"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// A match whose every stored answer refused the request proves nothing about
// the product the check names, whoever answered: a custom 403 page with no
// edge vendor's sign counts too.

const customForbidden = `<html><body><h1>Access denied</h1><p>Contact the help desk.</p></body></html>`

func cveFinding(tags []string, items ...ctis.EvidenceItem) ctis.Finding {
	return ctis.Finding{
		Severity: ctis.SeverityCritical, Tags: tags, EvidenceItems: items,
		Vulnerability: &ctis.VulnerabilityDetails{IDs: []ctis.VulnerabilityID{{Type: ctis.VulnerabilityIDCVE, ID: "CVE-2010-0738"}}},
	}
}

func TestScreenHoldsWhenEveryAnswerIsARefusal(t *testing.T) {
	for _, status := range []int{401, 403} {
		f := cveFinding([]string{"cve", "jboss"}, httpEvidence(status, customForbidden), httpEvidence(403, customForbidden))
		assert.Equal(t, []string{"refused_response"}, screenMatch(scannerReport(), &f).Reasons, "status %d", status)
	}
	// A check that names a CVE is held even when it is also tagged as a panel.
	panel := cveFinding([]string{"panel"}, httpEvidence(401, ""))
	assert.Equal(t, []string{"refused_response"}, screenMatch(scannerReport(), &panel).Reasons)
}

func TestScreenKeepsWhenOneAnswerIsOK(t *testing.T) {
	f := cveFinding(nil, httpEvidence(403, customForbidden), httpEvidence(200, "<title>Console</title>"))
	assert.Empty(t, screenMatch(scannerReport(), &f).Reasons)
}

func TestScreenKeepsChecksAboutTheRefusal(t *testing.T) {
	for name, f := range map[string]ctis.Finding{
		"edge detection": {Severity: ctis.SeverityLow, Tags: []string{"waf"}},
		"headers":        {Severity: ctis.SeverityLow, Tags: []string{"misconfig", "Headers"}},
		"admin panel":    {Severity: ctis.SeverityMedium, Tags: []string{"panel"}},
		"login page":     {Severity: ctis.SeverityLow, Tags: []string{"login"}},
		"informational":  {Severity: ctis.SeverityInfo},
	} {
		f.EvidenceItems = []ctis.EvidenceItem{httpEvidence(401, customForbidden)}
		assert.Empty(t, screenMatch(scannerReport(), &f).Reasons, name)
	}
}

func TestScreenIgnoresManualReport(t *testing.T) {
	f := cveFinding(nil, httpEvidence(403, customForbidden))
	r := &ctis.Report{Metadata: ctis.ReportMetadata{Channel: ctis.ChannelManual}}
	assert.Empty(t, screenMatch(r, &f).Reasons)
}

func TestScreenRefusalAddsNothingToAnEdgePage(t *testing.T) {
	f := cveFinding(nil, httpEvidence(403, cfChallengeBody, "Cf-Mitigated", "challenge"))
	assert.Equal(t, []string{vulnerability.HoldEdgeBlockPage}, screenMatch(scannerReport(), &f).Reasons)
}
