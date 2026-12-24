package aievidence

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func TestScannerWords(t *testing.T) {
	build := func(source vulnerability.FindingSource, message string) *vulnerability.Finding {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), source, "tool", vulnerability.SeverityHigh, message)
		require.NoError(t, err)
		f.SetTitle("js/path-injection")
		f.SetDescription("Uncontrolled data used in path expression")
		f.SetRemediation(&vulnerability.FindingRemediation{Recommendation: "Normalize the path.", FromRule: true})
		return f
	}
	const here = "This path depends on a user-provided value."

	w := ScannerWords(build(vulnerability.FindingSourceSAST, here))
	assert.Equal(t, here, w.Message)
	assert.Equal(t, "Normalize the path.", w.Advice)

	w = ScannerWords(build(vulnerability.FindingSourceSAST, "Uncontrolled data used in path expression"))
	assert.Empty(t, w.Message, "the description already says it")

	w = ScannerWords(build(vulnerability.FindingSourceDAST, "HTTP/1.1 200 OK"))
	assert.Empty(t, w.Message, "outside code a message can hold output, which has its own switch")

	w = ScannerWords(build(vulnerability.FindingSourceSecret, "key AKIAIOSFODNN7EXAMPLE in a.env"))
	assert.Empty(t, w.Message)
	assert.Empty(t, w.Advice, "a leaked secret sends neither")

	w = ScannerWords(build(vulnerability.FindingSourceSAST, "password = \"AKIAIOSFODNN7EXAMPLE\" is used here"))
	assert.NotContains(t, w.Message, "AKIAIOSFODNN7EXAMPLE", "a message quotes code, and code can hold a key")

	w = ScannerWords(build(vulnerability.FindingSourceSAST, "password = \"AKIAIOS\u200bFODNN7EXAMPLE\" is used here"))
	assert.NotContains(t, w.Message, "FODNN7EXAMPLE", "also when something invisible splits it")

	w = ScannerWords(build(vulnerability.FindingSourceSAST, "A value"+strings.Repeat("\u200b", 20)+" is used."))
	assert.True(t, w.Hidden)
}
