package aianalysis

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// FindQuote looks for a quote in the value of a field and returns the byte
// range of value that holds it. It must be there word for word, in the same
// case, and not cut inside a word, a number, a version, an identifier or a
// host name; a run of white space counts as one space. Callers show
// value[start:end], never the quote: what a person reads as a fact is always
// the field's own text (docs/specs/ai-explain-finding.md).
func FindQuote(value, quote string) (start, end int, ok bool) {
	want, _ := foldSpace(quote)
	if !strings.ContainsFunc(want, isWord) {
		return 0, 0, false
	}
	text, at := foldSpace(value)
	for from := 0; from <= len(text)-len(want); {
		i := strings.Index(text[from:], want)
		if i < 0 {
			break
		}
		i += from
		j := i + len(want)
		if !cutsWord(text, i) && !cutsWord(text, j) {
			return at[i], at[j-1] + 1, true
		}
		_, size := utf8.DecodeRuneInString(text[i:])
		from = i + size
	}
	return 0, 0, false
}

// foldSpace trims s, turns each run of white space into one space and leaves
// out invisible characters. at[i] is where byte i of the result stands in s.
func foldSpace(s string) (string, []int) {
	var b strings.Builder
	at := make([]int, 0, len(s))
	space := -1
	for i, r := range s {
		switch {
		case unicode.IsSpace(r):
			if space < 0 {
				space = i
			}
			continue
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			continue
		}
		if space >= 0 && b.Len() > 0 {
			b.WriteByte(' ')
			at = append(at, space)
		}
		space = -1
		_, size := utf8.DecodeRuneInString(s[i:])
		b.WriteString(s[i : i+size])
		for k := range size {
			at = append(at, i+k)
		}
	}
	return b.String(), at
}

func isWord(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}

// cutsWord reports whether position i of s stands inside one word. A dot
// between two word characters belongs to the word (1.0, example.com), and so
// does a hyphen in front of a digit (CVE-2024-1234).
func cutsWord(s string, i int) bool {
	before, n := utf8.DecodeLastRuneInString(s[:i])
	after, m := utf8.DecodeRuneInString(s[i:])
	if n == 0 || m == 0 {
		return false
	}
	joins := func(sep, next rune) bool {
		return isWord(next) && (sep == '.' || sep == '-' && unicode.IsDigit(next))
	}
	switch {
	case isWord(before) && isWord(after):
		return true
	case isWord(before):
		next, _ := utf8.DecodeRuneInString(s[i+m:])
		return joins(after, next)
	case isWord(after):
		prev, _ := utf8.DecodeLastRuneInString(s[:i-n])
		return isWord(prev) && joins(before, after)
	}
	return false
}
