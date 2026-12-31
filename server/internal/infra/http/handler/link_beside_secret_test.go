package handler

import (
	"encoding/json"
	"testing"
	"time"

	ccdom "github.com/openctemio/openctem/server/pkg/domain/compliancecheck"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext/linksample"
)

// SECURITY: a link beside, around or inside a secret never leaves it readable.
func TestAnswers_LinkBesideASecret(t *testing.T) {
	asText := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	linksample.Check(t, func(s string) string { return asText(guardUntrusted(map[string]any{"description": s})) })
	linksample.Check(t, func(s string) string { return asText(guardUntrusted(map[string]any{"title": s})) })
	linksample.Check(t, func(s string) string {
		return asText(toComplianceEvidence(ccdom.Evidence{Actual: s, Expected: s, Message: s}))
	})
	linksample.Check(t, func(s string) string { return scannerOutputResponse(s, &time.Time{}).Text })
	linksample.Check(t, func(s string) string {
		_, _, code := placeless(t)
		return asText(toFindingSourcesResponse([]vulnerability.SourceRecord{{Values: vulnerability.SourceRecordValues{
			Title: s, Description: s, Snippet: s, Recommendation: s, Message: s}}}, false, code))
	})
}
