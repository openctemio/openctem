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
	// The selectors that show a character as text or as an emoji.
	textSelector  = '\ufe0e'
	emojiSelector = '\ufe0f'
	keycapFrame   = '\u20e3'
)

// emoji holds the blocks and single characters that emoji come from. The braille
// patterns, among them the blank one, lie outside.
var emoji = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x00a9, Hi: 0x00a9, Stride: 1}, {Lo: 0x00ae, Hi: 0x00ae, Stride: 1},
		{Lo: 0x203c, Hi: 0x203c, Stride: 1}, {Lo: 0x2049, Hi: 0x2049, Stride: 1},
		{Lo: 0x2122, Hi: 0x2122, Stride: 1}, {Lo: 0x2139, Hi: 0x2139, Stride: 1},
		{Lo: 0x2190, Hi: 0x21ff, Stride: 1}, {Lo: 0x2300, Hi: 0x23ff, Stride: 1},
		{Lo: 0x24c2, Hi: 0x24c2, Stride: 1}, {Lo: 0x25a0, Hi: 0x27bf, Stride: 1},
		{Lo: 0x2900, Hi: 0x297f, Stride: 1}, {Lo: 0x2b00, Hi: 0x2bff, Stride: 1},
		{Lo: 0x3030, Hi: 0x3030, Stride: 1}, {Lo: 0x303d, Hi: 0x303d, Stride: 1},
		{Lo: 0x3297, Hi: 0x3297, Stride: 1}, {Lo: 0x3299, Hi: 0x3299, Stride: 1},
	},
	R32:         []unicode.Range32{{Lo: 0x1f000, Hi: 0x1faff, Stride: 1}},
	LatinOffset: 2,
}

// joiningScripts are written with the zero-width joiners between some letters.
var joiningScripts = []*unicode.RangeTable{
	unicode.Arabic, unicode.Syriac, unicode.Mongolian, unicode.Nko, unicode.Adlam,
	unicode.Devanagari, unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati, unicode.Oriya, unicode.Tamil,
	unicode.Telugu, unicode.Kannada, unicode.Malayalam, unicode.Sinhala, unicode.Khmer, unicode.Myanmar,
}

// visibleName is name without the characters nobody sees, for a name made by the
// server and to check one that a person typed. More than safetext.Clean, which
// other texts use: a name with an invisible character looks the same as another
// organization's. It keeps a joiner between two letters of a script that needs it
// or between two emoji, a selector directly behind an emoji, and a Mongolian
// variation selector behind a Mongolian letter.
func visibleName(name string) string {
	var seen []rune
	for _, r := range safetext.Clean(name) {
		if r == brailleBlank || (invisible(r) && !isJoiner(r) && !isEmojiSelector(r) && !isMongolianSelector(r)) {
			continue
		}
		seen = append(seen, r)
	}
	var b strings.Builder
	for i, r := range seen {
		switch {
		case isJoiner(r) && !betweenJoiningLetters(seen, i) && !(r == zeroWidthJoiner && betweenEmoji(seen, i)):
		case isEmojiSelector(r) && !behindEmoji(seen, i):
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

func isEmojiSelector(r rune) bool { return r == textSelector || r == emojiSelector }

// behindEmoji reports whether s[i] follows an emoji, or the digit of a keycap.
func behindEmoji(s []rune, i int) bool {
	if i == 0 {
		return false
	}
	before := s[i-1]
	keycap := i+1 < len(s) && s[i+1] == keycapFrame &&
		(before >= '0' && before <= '9' || before == '#' || before == '*')
	return keycap || unicode.Is(emoji, before)
}

// betweenEmoji reports whether the joiner s[i] makes one emoji of two.
func betweenEmoji(s []rune, i int) bool {
	if i+1 >= len(s) || !unicode.Is(emoji, s[i+1]) {
		return false
	}
	if i > 0 && isEmojiSelector(s[i-1]) {
		i--
	}
	return behindEmoji(s, i)
}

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
