package aitriage

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The model provider never gets the code line of a secret finding, however
// well the producer masked it; file and line still go, and other findings keep
// their snippet.
func TestTriagePrompt_NoSnippetForASecretFinding(t *testing.T) {
	s := &AITriageService{}
	const line = `db_password = "LINE-MARKER-REDACTED"`
	build := func(source vulnerability.FindingSource, ftype vulnerability.FindingType) string {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), source, "tool", vulnerability.SeverityHigh, "msg")
		require.NoError(t, err)
		f.SetFindingType(ftype)
		f.SetLocation("config/app.py", 12, 12, 0, 0)
		f.SetSnippet(line)
		f.SetContextSnippet("before()\n" + line + "\nafter()")
		p, _, _ := s.buildTriagePromptSafe(f, aipolicy.ClassRestricted, nil, known{hidden: noLeaks(f)})
		return p
	}
	for name, p := range map[string]string{
		"by type":   build(vulnerability.FindingSourceSAST, vulnerability.FindingTypeSecret),
		"by source": build(vulnerability.FindingSourceSecret, vulnerability.FindingTypeVulnerability),
	} {
		require.NotContains(t, p, "LINE-MARKER", name)
		require.NotContains(t, p, "after()", name)
		require.True(t, strings.Contains(p, "config/app.py"), name+": the file stays")
	}
	other := build(vulnerability.FindingSourceSAST, vulnerability.FindingTypeVulnerability)
	require.Contains(t, other, `db_password = "********"`, "other findings keep their snippet")
	require.NotContains(t, other, "LINE-MARKER", "without the value")
}

// A secret finding's description can quote the credential; the model
// provider gets it masked.
func TestTriagePrompt_RedactsSecretFindingDescription(t *testing.T) {
	s := &AITriageService{}
	const tok = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceSecret, "tool", vulnerability.SeverityHigh, "GitHub token")
	require.NoError(t, err)
	f.SetFindingType(vulnerability.FindingTypeSecret)
	f.SetDescription("Found token " + tok + " in config")
	p, _, _ := s.buildTriagePromptSafe(f, aipolicy.ClassRestricted, nil, known{hidden: noLeaks(f)})
	require.NotContains(t, p, "ghp_")
	require.Contains(t, p, "Found token")
}

// Source, tool, CVE, CWE, OWASP and compliance tags are identifiers a scanner
// or an import writes and are sent unmasked: one that carries a secret is left
// out, as for AI agents, and the others stay.
func TestTriagePrompt_LeavesOutAnIdentifierWithASecret(t *testing.T) {
	s := &AITriageService{}
	const tok = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	build := func(tool, cve, cwe, owasp, compliance string) string {
		f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceDAST, tool, vulnerability.SeverityHigh, "m")
		require.NoError(t, err)
		f.SetTitle("Open port")
		require.NoError(t, f.SetClassification(cve, nil, "", []string{cwe}, []string{owasp}))
		f.SetComplianceImpact([]string{compliance})
		p, _, _ := s.buildTriagePromptSafe(f, aipolicy.ClassRestricted, nil, known{hidden: noLeaks(f)})
		return p
	}
	const tool, cve, cwe, owasp, compliance = "tool-x", "CVE-2024-1234", "CWE-79", "A03:2021", "PCI-DSS"
	clean := build(tool, cve, cwe, owasp, compliance)
	for _, v := range []string{tool, cve, cwe, owasp, compliance} {
		require.Contains(t, clean, v)
	}
	for name, p := range map[string]string{
		"tool":       build(tok, cve, cwe, owasp, compliance),
		"cwe":        build(tool, cve, tok, owasp, compliance),
		"owasp":      build(tool, cve, cwe, tok, compliance),
		"compliance": build(tool, cve, cwe, owasp, tok),
	} {
		require.NotContains(t, p, "ghp_", name)
		require.Contains(t, p, cve, name+": the other fields stay")
	}
}

// The model provider gets code without its credentials.
func TestTriagePrompt_CodeWithoutCredentials(t *testing.T) {
	s := &AITriageService{}
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceIaC, "tool", vulnerability.SeverityHigh, "msg")
	require.NoError(t, err)
	f.SetLocation("deploy/app.yaml", 3, 3, 0, 0)
	f.SetSnippet("replicas: 3\ndb_password: example-value-1")
	p, _, _ := s.buildTriagePromptSafe(f, aipolicy.ClassRestricted, nil, known{hidden: noLeaks(f)})
	require.NotContains(t, p, "example-value-1")
	require.Contains(t, p, "replicas: 3")
}

// The same however the credential is written, and in the fields that are not
// masked, such as the tool name.
func TestTriagePrompt_RedactsASecretAsItIsSent(t *testing.T) {
	s := &AITriageService{}
	const head, tail = "ghp_abcdefghijklmnop", "qrstuvwxyz0123456789"
	wide := strings.Map(func(r rune) rune { return r - '!' + '\uff01' }, head+tail)
	for name, tok := range map[string]string{"plain": head + tail, "split": head + "\u2060" + tail, "full width": wide} {
		for _, source := range []vulnerability.FindingSource{vulnerability.FindingSourceSecret, vulnerability.FindingSourceSAST} {
			f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), source, "tool "+tok, vulnerability.SeverityHigh, "msg")
			require.NoError(t, err)
			f.SetTitle("Token " + tok)
			f.SetDescription("Found token " + tok + " in config")
			p, _, _ := s.buildTriagePromptSafe(f, aipolicy.ClassRestricted, nil, known{hidden: noLeaks(f)})
			require.NotContains(t, p, head, "%s, %s", name, source)
			require.NotContains(t, p, tail, "%s, %s", name, source)
			require.Contains(t, p, "Found token")
		}
	}
}
