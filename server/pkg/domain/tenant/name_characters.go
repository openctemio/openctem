package tenant

import (
	"strings"
	"unicode"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

const (
	zeroWidthNonJoiner = '\u200c'
	zeroWidthJoiner    = '\u200d'
	// brailleBlank is a printed character that looks like a space.
	brailleBlank = '\u2800'
)

// joiningScripts are written with the zero-width joiners between some letters.
var joiningScripts = []*unicode.RangeTable{
	unicode.Arabic, unicode.Syriac, unicode.Mongolian, unicode.Nko, unicode.Adlam,
	unicode.Devanagari, unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati, unicode.Oriya, unicode.Tamil,
	unicode.Telugu, unicode.Kannada, unicode.Malayalam, unicode.Sinhala, unicode.Khmer, unicode.Myanmar,
}

// visibleName is name without the characters nobody sees, for a name made by the
// server and to check one that a person typed. More than safetext.Clean, which
// other texts use: a name with an invisible character looks the same as another
// organization's. It keeps a joiner between two letters of a script that needs it,
// and a Mongolian variation selector behind a Mongolian letter.
func visibleName(name string) string {
	var seen []rune
	for _, r := range safetext.Clean(name) {
		if r == brailleBlank || (invisible(r) && !isJoiner(r) && !isMongolianSelector(r)) {
			continue
		}
		seen = append(seen, r)
	}
	var b strings.Builder
	for i, r := range seen {
		switch {
		case isJoiner(r) && !betweenJoiningLetters(seen, i):
		case isMongolianSelector(r) && !unicode.Is(unicode.Mongolian, letterBefore(seen, i)):
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// invisible reports a character a reader does not see. The signs that some
// scripts put before a number are format characters, and visible.
func invisible(r rune) bool {
	return safetext.WithoutHidden(string(r)) == "" && !unicode.Is(unicode.Prepended_Concatenation_Mark, r)
}

func isJoiner(r rune) bool { return r == zeroWidthJoiner || r == zeroWidthNonJoiner }

func isMongolianSelector(r rune) bool {
	return (r >= '\u180b' && r <= '\u180d') || r == '\u180f'
}

// betweenJoiningLetters reports whether the characters around s[i] belong to one
// script that uses joiners. The sign that ends an Indic consonant counts as part
// of it.
func betweenJoiningLetters(s []rune, i int) bool {
	if i+1 >= len(s) || !unicode.IsLetter(s[i+1]) {
		return false
	}
	before := letterBefore(s, i)
	for _, script := range joiningScripts {
		if unicode.Is(script, before) {
			return unicode.Is(script, s[i+1])
		}
	}
	return false
}

// letterBefore is the character before s[i] that is no accent shared by several
// scripts; 0 when there is none, or when it is neither a letter nor a mark.
func letterBefore(s []rune, i int) rune {
	for i--; i >= 0; i-- {
		switch {
		case isJoiner(s[i]) || isMongolianSelector(s[i]):
			return 0
		case unicode.Is(unicode.Inherited, s[i]):
			continue
		case unicode.IsLetter(s[i]) || unicode.IsMark(s[i]):
			return s[i]
		}
		return 0
	}
	return 0
}
