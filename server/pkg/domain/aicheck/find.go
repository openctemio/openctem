package aicheck

import (
	"strings"
	"unicode"
)

// Find gives the place of a quote in a text, in characters: the first one, the
// end not included. White space in the two may differ.
func Find(text, quote string) (from, to int, ok bool) {
	want := []rune(Squeeze(quote))
	if len(want) == 0 {
		return 0, 0, false
	}
	// The text with single spaces, and where each of its characters stands.
	in := []rune(text)
	flat := make([]rune, 0, len(in))
	at := make([]int, 0, len(in))
	for i, r := range in {
		if unicode.IsSpace(r) {
			if len(flat) == 0 || flat[len(flat)-1] == ' ' {
				continue
			}
			r = ' '
		}
		flat, at = append(flat, r), append(at, i)
	}
	hay := string(flat)
	i := strings.Index(hay, string(want))
	if i < 0 {
		return 0, 0, false
	}
	first := len([]rune(hay[:i]))
	return at[first], at[first+len(want)-1] + 1, true
}
