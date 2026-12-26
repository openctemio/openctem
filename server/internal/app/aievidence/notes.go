package aievidence

import (
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
)

// whyMissing says in a prompt why a part is not there.
var whyMissing = map[Reason]string{
	ReasonUnsafe:       "it could not be cleaned safely",
	ReasonLogin:        "its body is a sign-in and was removed",
	ReasonMatchRemoved: "the text the check matched is login data and was removed",
	ReasonTooLong:      "it is too long",
	ReasonCut:          "it was cut, and it is not known which place the check matched. What is not in it may be in the part you do not see",
}

// Notes are the platform's own sentences for the model about what is cut,
// left out or not shown. They hold no text of the finding. A part above the
// ceiling is not sent, so nothing is said about its cut.
func (e Evidence) Notes(ceiling aipolicy.Class) []string {
	var out []string
	for _, p := range e.Parts {
		if p.Cut && aipolicy.Allowed(p.Field, ceiling) {
			out = append(out, fmt.Sprintf("%s is a part of what is stored; %s marks the places.", p.Field, cutMark))
		}
	}
	for _, m := range e.Missing {
		if m.Reason == ReasonOtherPage {
			out = append(out, "The recorded request asks for another page than the one the finding is about.")
			continue
		}
		if why := whyMissing[m.Reason]; why != "" {
			out = append(out, fmt.Sprintf("Something of %s is not here: %s.", m.Field, why))
		}
	}
	if e.Others > 0 {
		out = append(out, fmt.Sprintf("%d more requests and answers are stored and not shown.", e.Others))
	}
	return out
}

// LeftOut is the platform's sentence about parts that are not sent although they
// may be recorded, beside others that are; "" for none.
func LeftOut(fields []aipolicy.Field) string {
	if len(fields) == 0 {
		return ""
	}
	names := make([]string, 0, len(fields))
	for _, f := range fields {
		names = append(names, string(f))
	}
	slices.Sort(names)
	return "Not included here, although it may be recorded: " + strings.Join(names, ", ") + ". Do not conclude that there is none."
}

// NoneSent is the platform's sentence for a question that goes without any
// recorded text: that nothing was sent must not read as "nothing is recorded".
func (e Evidence) NoneSent(ceiling aipolicy.Class) string { return NoneSent(e.Recorded, ceiling) }

// NoneSent is Evidence.NoneSent for a caller that has the number alone. recorded
// is nil when it was not looked up. The number is internal data.
func NoneSent(recorded *int, ceiling aipolicy.Class) string {
	const careful = " Do not conclude that there is none; say what you would need to see."
	switch {
	case recorded == nil || !aipolicy.ClassInternal.AtMost(ceiling):
		return "Evidence may be recorded for this finding and is not included here." + careful
	case *recorded == 0:
		return "No evidence is recorded for this finding."
	case *recorded == 1:
		return "1 piece of evidence is recorded for this finding and is not included here." + careful
	}
	return fmt.Sprintf("%d pieces of evidence are recorded for this finding and are not included here.%s", *recorded, careful)
}
