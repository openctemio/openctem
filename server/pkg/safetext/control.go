package safetext

import (
	"strings"
	"unicode"
)

// IsOneLine reports whether s has no control character at all: what a name typed
// into one field may hold. PostgreSQL refuses a NUL in text, so an unchecked one
// fails only where a value is stored.
func IsOneLine(s string) bool { return !strings.ContainsFunc(s, unicode.IsControl) }

// IsPlainLines is IsOneLine for a field of several lines: tab and line breaks
// are allowed.
func IsPlainLines(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool {
		return r != '\n' && r != '\r' && r != '\t' && unicode.IsControl(r)
	})
}
