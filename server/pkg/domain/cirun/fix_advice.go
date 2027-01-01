package cirun

import (
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// FixAdvice is what a verdict's line says about fixing its finding.
type FixAdvice struct {
	// Recommendation is the finding's remediation text, from a tool or a
	// rule: untrusted.
	Recommendation string
	// Through is the direct dependency that brings in a vulnerable library
	// that is not one; "" when the library is direct or it is not known.
	Through string
}

// MaxFixRunes bounds the fix text a line carries.
const MaxFixRunes = 300

// genericSecret is the kind of a secret whose kind is not known.
const genericSecret = "generic_secret"

// IsSecretLine reports whether the line is about a secret. Such a line is
// written with fixed words: nothing a tool said about it is repeated.
func (r GateReason) IsSecretLine() bool {
	return r.SecretType != "" || r.Code == ReasonSecret || r.Code == ReasonSecretPreExisting
}

// AdviceIDs returns the findings whose lines can carry advice: at most
// MaxReasons, and no secret.
func (v *GateVerdict) AdviceIDs() []shared.ID {
	ids := make([]shared.ID, 0, len(v.Reasons))
	for _, r := range v.Reasons {
		if r.FindingID == "" || r.IsSecretLine() || len(ids) == MaxReasons {
			continue
		}
		if id, err := shared.IDFromString(r.FindingID); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

// AddFixAdvice puts the advice on the verdict's lines. A library's line
// keeps the version to move to and gets the dependency that brings it in;
// another line gets the recommendation.
func (v *GateVerdict) AddFixAdvice(advice map[shared.ID]FixAdvice) {
	for i := range v.Reasons {
		r := &v.Reasons[i]
		if r.FindingID == "" || r.IsSecretLine() {
			continue
		}
		id, err := shared.IDFromString(r.FindingID)
		if err != nil {
			continue
		}
		a := advice[id]
		if r.Package != "" {
			r.Through = SanitizeLabel(safetext.RedactSecrets(a.Through), 100)
			continue
		}
		r.Fix = strings.TrimSpace(SanitizeLabel(safetext.RedactSecrets(a.Recommendation), MaxFixRunes))
	}
}
