package codesecret

import (
	"regexp"
	"strings"
)

// form is one way a credential is written, and what hides its value.
type form struct {
	name string
	// received: also hidden in code that is about to be stored (Received). What
	// is hidden there is lost, and keys made from masked code are compared with
	// older ones, so a new form is for display only.
	received bool
	hide     func(code string, kind fileKind) string
}

// forms is the one table of forms, in the order they are applied.
var forms = []form{
	{"rules of the report format", true, maskSharedForms},
	{"names of credentials", true, func(code string, kind fileKind) string {
		return maskNamed(code, kind, names{isCredentialName, hinted})
	}},
	{"other names of credentials", false, func(code string, kind fileKind) string {
		return maskNamed(code, kind, names{isShownName, hintedShown})
	}},
	{"literals and commands", false, maskLiterals},
	{"one mask for every length", false, func(code string, _ fileKind) string {
		if !strings.Contains(code, shortMask) {
			return code
		}
		return shortMasked.ReplaceAllString(code, "${1}"+Hidden+"${2}")
	}},
}

// shortMask is what the rules of the report format write for a value of less than
// 16 characters, which tells that it is short.
const shortMask = "REDACTED"

var shortMasked = regexp.MustCompile("([\"'`=:][ \\t]?)" + shortMask + "([\"'`@&;,\\s\\\\)}]|$)")

// Received returns code as it may be stored: the values of the well-known forms
// are hidden for good. file is the path of the code when known (else "").
func Received(code, file string) string { return apply(code, file, false) }

// Mask returns code with every credential value hidden, for a reader, a model or
// another system. It hides at least what Received hides. file is the path of the
// code when known (else ""): it tells configuration, where a value without quotes
// is the value, from source code, where it is an expression. Line breaks are
// kept, and masked code comes back unchanged.
//
// A key made from code (vulnerability.SnippetHash) is not taken from its result:
// a form that is learned later would change the key.
func Mask(code, file string) string { return apply(code, file, true) }

func apply(code, file string, shown bool) string {
	if code == "" {
		return code
	}
	kind := kindOf(file)
	for _, f := range forms {
		if f.received || shown {
			code = f.hide(code, kind)
		}
	}
	return code
}
