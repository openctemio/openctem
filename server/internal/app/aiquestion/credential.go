package aiquestion

import (
	"regexp"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// credentialCWEs are the weaknesses that are about a stored credential itself.
// Others, such as a hard-coded constant (547), can be about an address.
var credentialCWEs = []string{"256", "257", "258", "259", "260", "321", "522", "555", "798", "1391", "1392", "1393", "1394"}

var (
	cweNumber       = regexp.MustCompile(`[0-9]+`)
	credentialWords = regexp.MustCompile(`(?i)passw(?:or)?d|passphrase|\bpwd\b|secret|credential|token|(?:api|access|private|auth|account|encryption|crypto(?:graphic)?|signing|jwt|ssh)[\s_.\-]*key|hard[\s_\-]*cod(?:ed|ing)?[\s_\-]*keys?\b`)
	// hiddenSecret is a secret that was taken out: by a scanner, on receipt or by
	// the mask of the question.
	hiddenSecret = regexp.MustCompile(`\*{3}|•{3}|(?i:redacted)|\bSECRET_[0-9]+\b`)
)

// valueHidden reports that a finding in code or configuration is about a
// password, key or token, and that its lines hold a value that was taken out.
// It takes too much rather than too little: such a finding goes to a person. In
// what a web page or a service answered the value decides nothing.
func valueHidden(f *vulnerability.Finding, lines []string) bool {
	switch f.Source() {
	case vulnerability.FindingSourceDAST, vulnerability.FindingSourceEASM, vulnerability.FindingSourceVA, vulnerability.FindingSourceCSPM:
		return false
	}
	about := slices.ContainsFunc([]string{f.RuleID(), f.RuleName(), f.Title(), f.Message()}, credentialWords.MatchString) ||
		slices.ContainsFunc(f.CWEIDs(), func(id string) bool {
			return slices.Contains(credentialCWEs, strings.TrimLeft(cweNumber.FindString(id), "0"))
		})
	return about && slices.ContainsFunc(lines, hiddenSecret.MatchString)
}

// holdsLines: the field is lines of a file, or what a tool printed of one.
func holdsLines(f aipolicy.Field) bool {
	return f == aipolicy.FieldFindingSnippet || f == aipolicy.FieldFindingContext || f == aipolicy.FieldFindingFlow || f == aipolicy.FieldFindingOutput
}
