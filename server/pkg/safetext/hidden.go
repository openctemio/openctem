package safetext

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// isHidden reports a character a reader does not see. More than Clean removes:
// joiners, soft hyphens and variation selectors belong in a text, but they do
// not make a credential another one. A CR is a line break and hides nothing.
func isHidden(r rune) bool { return r != '\r' && unseenByPerson(r) }

// WithoutHidden returns s without the characters a reader does not see. For
// comparing and searching; Clean is for text that is shown.
func WithoutHidden(s string) string {
	if !strings.ContainsFunc(s, isHidden) {
		return s
	}
	seen, _ := drop(s, isHidden, nil)
	return seen
}

// HiddenClassSQL is the inside of a character class of a PostgreSQL regular
// expression: the characters a reader does not see (TestHiddenClassSQL).
const HiddenClassSQL = `\u0001-\u0008\u000B-\u000C\u000E-\u001F\u007F-\u009F\u00AD\u034F\u0600-\u0605\u061C\u06DD\u070F\u0890-\u0891\u08E2\u115F-\u1160\u17B4-\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E` +
	`\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF0-\uFFFB\U000110BD\U000110CD\U00013430-\U0001343F\U0001BCA0-\U0001BCA3\U0001D173-\U0001D17A\U000E0000-\U000E0FFF`

// hiddenGap says that skipped bytes of the original text stand before the byte
// at of the text without hidden characters.
type hiddenGap struct{ at, skipped int }

type hiddenGaps []hiddenGap

// position returns the place of the byte at pos in the original text.
func (g hiddenGaps) position(pos int) int {
	i := sort.Search(len(g), func(i int) bool { return g[i].at > pos })
	if i == 0 {
		return pos
	}
	return pos + g[i-1].skipped
}

// withoutHidden returns s without the characters a reader does not see, and where
// they stood.
func withoutHidden(s string) (string, hiddenGaps) { return without(s, isHidden) }

// without returns s without the characters gone names. Where one stood between a
// credential and a word, a space stays: without it the word would run into the
// credential, and no rule would know its shape.
func without(s string, gone func(rune) bool) (string, hiddenGaps) {
	joined, gaps := drop(s, gone, nil)
	spaces := edges(joined, gaps)
	if len(spaces) == 0 {
		return joined, gaps
	}
	return drop(s, gone, spaces)
}

// drop leaves the characters out. spaces are the places in the result that get a
// space instead.
func drop(s string, gone func(rune) bool, spaces map[int]bool) (string, hiddenGaps) {
	var b strings.Builder
	b.Grow(len(s))
	var gaps hiddenGaps
	skipped, added := 0, 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if !gone(r) {
			b.WriteString(s[i : i+size])
			i += size
			continue
		}
		skipped += size
		if at := b.Len() - added; spaces[at] {
			delete(spaces, at)
			b.WriteByte(' ')
			skipped--
			added++
		}
		if last := len(gaps) - 1; last >= 0 && gaps[last].at == b.Len() {
			gaps[last].skipped = skipped
		} else {
			gaps = append(gaps, hiddenGap{at: b.Len(), skipped: skipped})
		}
		i += size
	}
	return b.String(), gaps
}

// maxStart is how much of the text behind a gap is read for the start of a
// credential.
const maxStart = 512

// startsSecret matches what a rule of find begins with, at the start of a text.
var startsSecret = regexp.MustCompile(`^(?:(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}` +
	`|eyJ[A-Za-z0-9_-]{8}|gh[pousr]_[0-9A-Za-z]|github_pat_|xox[abeprs]-|xapp-|ya29\.` +
	`|(?i:(?:authorization|(?:set-)?cookie|api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key` +
	`|(?:access|refresh|id|auth)[_-]?token|secret|password|passwd|pwd|token|auth)\\?["']?\s*[:=]|bearer\s))`)

// fixedSecret matches the credentials of a fixed length: a letter right behind
// one makes it another word. The others take that letter in.
var fixedSecret = regexp.MustCompile(`\b(?:(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35})`)

// edges returns the gaps in text at which a credential begins or ends and that
// would join it to a word.
func edges(text string, gaps hiddenGaps) map[int]bool {
	joins := map[int]bool{}
	for _, g := range gaps {
		if g.at > 0 && g.at < len(text) && isWord(text[g.at-1]) && isWord(text[g.at]) {
			joins[g.at] = true
		}
	}
	if len(joins) == 0 {
		return nil
	}
	var at []int
	for g := range joins {
		behind := text[g:min(len(text), g+maxStart)]
		if !startsSecret.MatchString(behind) {
			continue
		}
		at = append(at, g)
		if m := fixedSecret.FindStringIndex(behind); len(m) == 2 && m[0] == 0 && joins[g+m[1]] {
			at = append(at, g+m[1])
		}
	}
	for _, m := range fixedSecret.FindAllStringIndex(text, -1) {
		if joins[m[1]] {
			at = append(at, m[1])
		}
	}
	if len(at) == 0 {
		return nil
	}
	spans, _ := find(text)
	found := joinSpans(spans)
	out := map[int]bool{}
	for _, g := range at {
		i := sort.Search(len(found), func(i int) bool { return found[i].End > g })
		if i == len(found) || found[i].Start >= g { // not inside one that is found
			out[g] = true
		}
	}
	return out
}

// isWord reports a byte that \b counts as part of a word.
func isWord(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}
