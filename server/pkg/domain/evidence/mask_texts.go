package evidence

import (
	"maps"
	"slices"
	"strings"
)

// MarkSeparator stands between the kind and the mark in the placeholders of
// MaskTexts («secret:cookie__kqzva#1»). No kind holds it.
const MarkSeparator = "__"

// MaskTexts masks the secrets of several texts read together and returns each
// placeholder's value. Unlike Mask it stores nothing and changes nothing else:
//
//   - mark(value), lower-case letters, is part of the value's placeholder. So
//     a placeholder names one value wherever it stands and whatever else
//     changes: one read before the value was replaced names nothing later;
//   - a value found in one text is hidden in all of them;
//   - a placeholder already in a text stays as it is and is not given out;
//   - every match is masked, however many there are;
//   - e-mail addresses stay: Mask hides them after the secrets, and so does
//     the caller.
func MaskTexts(texts []string, mark func(value string) string) ([]string, map[string]string) {
	m := newMasker()
	m.all, m.mark, m.taken = true, mark, map[string]bool{}
	for _, s := range texts {
		for _, p := range Placeholders(s) {
			m.taken[p] = true
		}
	}
	for _, s := range texts {
		m.collectText(s, false)
	}
	// The texts' own placeholders come first, so no value is replaced inside
	// one.
	r := m.replacer(slices.Sorted(maps.Keys(m.taken))...)
	out := make([]string, len(texts))
	for i, s := range texts {
		out[i] = r.Replace(s)
	}
	values := make(map[string]string, len(m.byValue))
	for v, p := range m.byValue {
		values[p] = v
	}
	return out, values
}

// PlaceholderMark is the mark in a placeholder of MaskTexts, or "".
func PlaceholderMark(p string) string {
	_, rest, _ := strings.Cut(p, MarkSeparator)
	mark, _, _ := strings.Cut(rest, "#")
	return mark
}

// StripPlaceholders removes every placeholder from s.
func StripPlaceholders(s string) string {
	if !strings.Contains(s, placeholderPrefix) {
		return s
	}
	return placeholderPattern.ReplaceAllString(s, "")
}
