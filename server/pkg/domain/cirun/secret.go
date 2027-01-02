package cirun

import "strings"

// Which secret findings page (RFC-051 §gate, research 148 section 9.1 #3).
//
// A secret that a heuristic rule guessed at (a hard-coded password literal, a
// high-entropy string) does not stop every pipeline and does not open a
// rotation task; it follows the policy's severity and modes like any other
// finding. Everything else (a provider-specific key shape) blocks the gate and
// is raised as an organization finding with a rotation task, whatever was said
// about the key's validity.

// genericSecretRules is the allowlist of scanner rule ids known to be
// heuristic (not provider-specific). A rule id is matched exactly (after
// lower-casing, and by its last dotted or slashed segment for a qualified
// id), never by substring: a provider rule whose id merely contains "pwd" or
// "password" must still page.
var genericSecretRules = map[string]struct{}{
	"generic-api-key":              {},
	"generic-secret":               {},
	"generic-password":             {},
	"generic-credential":           {},
	"hardcoded-password":           {},
	"hardcoded-secret":             {},
	"hardcoded-credential":         {},
	"hardcoded-credentials":        {},
	"hard-coded-password":          {},
	"hard_coded_password":          {},
	"high-entropy":                 {},
	"high-entropy-string":          {},
	"high-entropy-secret":          {},
	"credential-literal":           {},
	"detected-generic-secret":      {},
	"detected-generic-api-key":     {},
	"detected-hardcoded-password":  {},
	"detected-high-entropy-string": {},
}

// GenericSecretRule reports whether ruleID is on the allowlist of generic or
// heuristic secret rules, whose hits often are not credentials.
func GenericSecretRule(ruleID string) bool {
	id := strings.ToLower(strings.TrimSpace(ruleID))
	if _, ok := genericSecretRules[id]; ok {
		return true
	}
	if i := strings.LastIndexAny(id, "./"); i >= 0 {
		_, ok := genericSecretRules[id[i+1:]]
		return ok
	}
	return false
}

// IsSecret reports whether the finding is a secret finding.
func (f RunFinding) IsSecret() bool {
	return strings.EqualFold(f.FindingType, "secret")
}

// SecretPages reports whether a secret finding blocks the gate and is raised
// as an organization finding with a rotation task: it is a secret and its rule
// is not a generic one. Validity does not lower it: a refused key pages like an
// unchecked one.
func (f RunFinding) SecretPages() bool {
	return f.IsSecret() && !GenericSecretRule(f.RuleID)
}

// SecretIdentity is what makes two secret findings the same credential: its
// keyed fingerprint when the platform wrote one, otherwise the finding's own
// fingerprint (one secret on one repository).
func (f RunFinding) SecretIdentity() string {
	if f.SecretFingerprint != "" {
		return f.SecretFingerprint
	}
	return f.Fingerprint
}
