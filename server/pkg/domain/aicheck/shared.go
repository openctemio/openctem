package aicheck

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// ThisAsset stands in an answer for the name of the asset it was given about,
// where a finding of another asset got the same answer.
const ThisAsset = "[this asset]"

// ForAnother is a text of an answer as a finding of another asset shows it: names
// are those of the asset that was asked about. "" is a text that may still say
// which one that was. SECURITY: the reader may not be allowed to see that asset.
func ForAnother(text string, names []string) string {
	for _, n := range names {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		text = replaceName(text, n)
	}
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSpace(n)); n == "" {
			continue
		}
		rest := strings.ToLower(strings.ReplaceAll(text, ThisAsset, " "))
		if utf8.RuneCountInString(n) >= 4 && strings.Contains(rest, n) {
			return "" // a part of a longer name
		}
		if short := tellingPart(n); short != "" && strings.Contains(rest, short) {
			return ""
		}
	}
	return text
}

// ForAnotherReasons is ForAnother for the reasons of an answer: one that says
// nothing any more is left out.
func ForAnotherReasons(in []Reason, names []string) []Reason {
	out := make([]Reason, 0, len(in))
	for _, r := range in {
		quote := r.Quote
		r.Text, r.Quote = ForAnother(r.Text, names), ForAnother(r.Quote, names)
		if r.Quote != quote { // the place is that of the other text
			r.From, r.To = 0, 0
		}
		if r.Text != "" || r.Quote != "" {
			out = append(out, r)
		}
	}
	return out
}

// tellingPart is the first part of a dotted name when it is no everyday word:
// "hr-db01" of "hr-db01.example.com", not "www".
func tellingPart(name string) string {
	first, _, dotted := strings.Cut(name, ".")
	if !dotted || strings.Trim(first, "0123456789") == "" {
		return ""
	}
	if len(first) >= 8 || strings.ContainsAny(first, "-_0123456789") {
		return first
	}
	return ""
}

// replaceName puts ThisAsset in place of every whole name, in any case.
func replaceName(text, name string) string {
	n := utf8.RuneCountInString(name)
	runes := []rune(text)
	var b strings.Builder
	for i := 0; i < len(runes); {
		if i+n <= len(runes) && strings.EqualFold(string(runes[i:i+n]), name) && endsBefore(runes, i) && endsAfter(runes, i+n) {
			b.WriteString(ThisAsset)
			i += n
			continue
		}
		b.WriteRune(runes[i])
		i++
	}
	return b.String()
}

func ofName(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' }

func endsBefore(r []rune, i int) bool { return i == 0 || !ofName(r[i-1]) && r[i-1] != '.' }

func endsAfter(r []rune, i int) bool {
	return i >= len(r) || !ofName(r[i]) && (r[i] != '.' || i+1 >= len(r) || !ofName(r[i+1]))
}
