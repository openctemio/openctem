package codeview

import (
	"regexp"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

var (
	// credentialCWEs are the weaknesses that are about a stored credential itself.
	// Others, such as a hard-coded constant (547), can be about an address.
	credentialCWEs = []string{"256", "257", "258", "259", "260", "321", "522", "555", "798", "1391", "1392", "1393", "1394"}
	// storedCWEs always hide the reported line.
	storedCWEs      = []string{"256", "259", "321", "522", "798"}
	cweNumber       = regexp.MustCompile(`[0-9]+`)
	credentialWords = regexp.MustCompile(`(?i)passw(?:or)?d|passphrase|\bpwd\b|secret|credential|token|(?:api|access|private|auth|account|encryption|crypto(?:graphic)?|signing|jwt|ssh)[\s_.\-]*key|hard[\s_\-]*cod(?:ed|ing)?[\s_\-]*keys?\b`)
	// hiddenSecret is a secret that was taken out: by a scanner, on receipt or by
	// a mask.
	hiddenSecret = regexp.MustCompile(`\*{3}|•{3}|(?i:redacted)|\bSECRET_[0-9]+\b|\[line hidden\]`)
)

func hasStoredCWE(ids []string) bool { return anyCWE(ids, storedCWEs) }

func anyCWE(ids, of []string) bool {
	return slices.ContainsFunc(ids, func(id string) bool {
		return slices.Contains(of, strings.TrimLeft(cweNumber.FindString(id), "0"))
	})
}

// ValueHidden reports that a finding in code or configuration is about a
// password, key or token, and that lines hold a value that was taken out. It
// takes too much rather than too little. In what a web page or a service
// answered the value decides nothing.
func ValueHidden(f *vulnerability.Finding, lines []string) bool {
	switch f.Source() {
	case vulnerability.FindingSourceDAST, vulnerability.FindingSourceEASM, vulnerability.FindingSourceVA, vulnerability.FindingSourceCSPM:
		return false
	}
	about := slices.ContainsFunc([]string{f.RuleID(), f.RuleName(), f.Title(), f.Message()}, credentialWords.MatchString) ||
		anyCWE(f.CWEIDs(), credentialCWEs)
	return about && slices.ContainsFunc(lines, hiddenSecret.MatchString)
}

// credentialRule: the finding is about a stored credential, so its reported
// line is read as strictly as a leaked secret, with or without a secret
// finding beside it.
func credentialRule(f *vulnerability.Finding) bool {
	return hasStoredCWE(f.CWEIDs()) || ValueHidden(f, []string{f.Snippet(), f.ContextSnippet()})
}
