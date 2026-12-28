package aievidence

import (
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// codeSources are the sources whose message is about a line of code. In other
// sources a message can hold output of the tool, which leaves only with the
// evidence switch (docs/specs/ai-evidence.md).
var codeSources = []vulnerability.FindingSource{
	vulnerability.FindingSourceSAST, vulnerability.FindingSourceSARIF, vulnerability.FindingSourceIaC,
}

// Words are what a scanner says about a finding besides title and description.
// They are untrusted and no evidence.
type Words struct {
	// Message is what it says about the place, Advice how to fix it.
	Message, Advice string
	// Hidden: a text carried characters that nobody sees.
	Hidden bool
}

// ScannerWords returns them without known forms of keys and tokens; the caller
// cleans, masks and fences the text as every other. A message that the title or
// the description already holds is left out. A leaked secret sends neither.
func ScannerWords(f *vulnerability.Finding) Words {
	var w Words
	if f == nil || f.FindingType() == vulnerability.FindingTypeSecret || f.Source() == vulnerability.FindingSourceSecret {
		return w
	}
	take := func(s string) string {
		seen, hidden := safetext.CleanForModel(s) // nothing invisible may split a secret
		w.Hidden = w.Hidden || hidden
		return safetext.RedactSecrets(strings.TrimSpace(seen))
	}
	if m := strings.TrimSpace(f.Message()); m != "" && slices.Contains(codeSources, f.Source()) &&
		!strings.Contains(f.Title(), m) && !strings.Contains(f.Description(), m) {
		w.Message = take(m)
	}
	if r := f.Remediation(); r != nil {
		w.Advice = take(r.Recommendation)
	}
	return w
}
