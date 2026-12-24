package safetext

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// isHidden reports a character a reader does not see. More than Clean removes:
// joiners, soft hyphens and variation selectors belong in a text, but they do
// not make a credential another one. A CR is a line break and hides nothing.
func isHidden(r rune) bool {
	switch {
	case r == '\r':
		return false
	case r == 0x200c, r == 0x200d, // ZWNJ ZWJ
		r == 0x00ad, r == 0x034f, // soft hyphen, grapheme joiner
		r >= 0xfe00 && r <= 0xfe0f: // variation selectors
		return true
	}
	return isInvisibleControl(r)
}

// WithoutHidden returns s without the characters a reader does not see. For
// comparing and searching; Clean is for text that is shown.
func WithoutHidden(s string) string {
	if !strings.ContainsFunc(s, isHidden) {
		return s
	}
	seen, _ := withoutHidden(s)
	return seen
}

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

func withoutHidden(s string) (string, hiddenGaps) {
	var b strings.Builder
	b.Grow(len(s))
	var gaps hiddenGaps
	skipped := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if !isHidden(r) {
			b.WriteString(s[i : i+size])
			i += size
			continue
		}
		skipped += size
		if last := len(gaps) - 1; last >= 0 && gaps[last].at == b.Len() {
			gaps[last].skipped = skipped
		} else {
			gaps = append(gaps, hiddenGap{at: b.Len(), skipped: skipped})
		}
		i += size
	}
	return b.String(), gaps
}
