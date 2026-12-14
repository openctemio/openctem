package report

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/bidi"
)

// Right-to-left text in the PDF. The PDF writer places glyphs left to right
// in the order it is given and does no shaping, so text in Arabic or Hebrew
// is prepared here: Arabic letters take their joined forms (shapeArabic) and
// each printed line is put in visual order (visualLine).

// hasRTL reports whether s holds a right-to-left character.
func hasRTL(s string) bool {
	for _, r := range s {
		if isRTLRune(r) {
			return true
		}
	}
	return false
}

func isRTLRune(r rune) bool {
	if r < 0x0590 {
		return false
	}
	return (r >= 0x0590 && r <= 0x08FF) || (r >= 0xFB1D && r <= 0xFDFF) || (r >= 0xFE70 && r <= 0xFEFF)
}

// Joining behavior of a character for Arabic shaping.
const (
	joinNone  = iota // does not join (also every non-Arabic character)
	joinRight        // joins to the letter before it only (alef, dal, reh, waw)
	joinDual         // joins on both sides
	joinCause        // tatweel, zero-width joiner: makes adjacent letters join
	joinSkip         // marks: ignored when looking for the adjacent letter
)

func joining(r rune) int {
	switch {
	case r == 'ـ' || r == '‍':
		return joinCause
	case unicode.Is(unicode.Mn, r):
		return joinSkip
	}
	f, ok := arabicForms[r]
	switch {
	case !ok:
		return joinNone
	case f[2] != 0 && f[3] != 0:
		return joinDual
	case f[1] != 0:
		return joinRight
	default:
		return joinNone
	}
}

// shapeArabic replaces each Arabic letter by the presentation form its
// adjacent letters call for (isolated, final, initial, medial) and a lam followed
// by an alef by their ligature. A form the font lacks leaves the letter as it
// is. The text stays in reading order.
func shapeArabic(s string, has func(rune) bool) string {
	in := []rune(s)
	out := make([]rune, 0, len(in))
	// adjacent is the joining kind of the nearest character that is not a mark.
	adjacent := func(i, step int) int {
		for j := i + step; j >= 0 && j < len(in); j += step {
			if k := joining(in[j]); k != joinSkip {
				return k
			}
		}
		return joinNone
	}
	for i := 0; i < len(in); i++ {
		r := in[i]
		kind := joining(r)
		if kind != joinRight && kind != joinDual {
			out = append(out, r)
			continue
		}
		before := adjacent(i, -1)
		joinsPrev := before == joinDual || before == joinCause
		// Lam and the alef after it print as one ligature.
		if r == 'ل' && i+1 < len(in) {
			if lig, ok := lamAlefForms[in[i+1]]; ok {
				form := lig[0]
				if joinsPrev {
					form = lig[1]
				}
				if has(form) {
					out = append(out, form)
					i++
					continue
				}
			}
		}
		after := adjacent(i, 1)
		joinsNext := kind == joinDual && (after == joinDual || after == joinRight || after == joinCause)
		forms := arabicForms[r]
		form := forms[0]
		switch {
		case joinsPrev && joinsNext:
			form = forms[3]
		case joinsPrev:
			form = forms[1]
		case joinsNext:
			form = forms[2]
		}
		if form == 0 || !has(form) {
			form = r
		}
		out = append(out, form)
	}
	return string(out)
}

// paragraphDirection is the base direction of a paragraph of the report. The
// report is a left-to-right document, so a paragraph that mixes directions
// keeps left to right as its base (a name in Arabic inside an English line
// reads in place); a paragraph written only in right-to-left script is laid
// out right to left, so its numbers and punctuation fall on the correct side.
func paragraphDirection(s string) bidi.Direction {
	rtl := false
	for _, r := range s {
		p, _ := bidi.LookupRune(r)
		switch p.Class() {
		case bidi.L:
			return bidi.LeftToRight
		case bidi.R, bidi.AL:
			rtl = true
		}
	}
	if rtl {
		return bidi.RightToLeft
	}
	return bidi.LeftToRight
}

// leftToRightMark gives a line a left-to-right first character, which fixes
// its base direction whatever the next letter is.
const leftToRightMark = "\u200E"

// visualLine puts one printed line into visual order (left to right on the
// page) for a paragraph of the given base direction. A line the bidirectional
// algorithm cannot order is returned unchanged: every character still prints.
func visualLine(line string, base bidi.Direction) string {
	if !hasRTL(line) {
		return line
	}
	text := line
	if base == bidi.LeftToRight {
		text = leftToRightMark + line
	}
	var p bidi.Paragraph
	if _, err := p.SetString(text, bidi.DefaultDirection(base)); err != nil {
		return line
	}
	order, err := p.Order()
	if err != nil {
		return line
	}
	runs := make([]bidiRun, 0, order.NumRuns())
	for i := 0; i < order.NumRuns(); i++ {
		run := order.Run(i)
		runs = append(runs, bidiRun{text: run.String(), rtl: run.Direction() == bidi.RightToLeft})
	}
	if base == bidi.LeftToRight {
		pairBrackets(runs)
	}
	parts := make([]string, len(runs))
	for i, run := range runs {
		parts[i] = run.text
		if run.rtl {
			parts[i] = bidi.ReverseString(run.text)
		}
	}
	if base == bidi.RightToLeft {
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
	}
	return strings.ReplaceAll(strings.Join(parts, ""), leftToRightMark, "")
}

type bidiRun struct {
	text string
	rtl  bool
}

var bracketPairs = map[rune]rune{'(': ')', '[': ']', '{': '}'}

// pairBrackets keeps a pair of brackets in one direction where a
// right-to-left run meets the left-to-right run after it: an opening bracket
// left at the end of the right-to-left run moves to the text it opens, and a
// closing bracket at the start of the left-to-right run moves back to the
// run that holds its opening one. Without this "(client)" after a name in
// Arabic printed as "client))".
func pairBrackets(runs []bidiRun) {
	for i := 0; i+1 < len(runs); i++ {
		if !runs[i].rtl || runs[i+1].rtl {
			continue
		}
		cur, next := []rune(runs[i].text), []rune(runs[i+1].text)
		if len(cur) == 0 || len(next) == 0 {
			continue
		}
		if closer, ok := bracketPairs[cur[len(cur)-1]]; ok && strings.ContainsRune(runs[i+1].text, closer) {
			runs[i].text = string(cur[:len(cur)-1])
			runs[i+1].text = string(cur[len(cur)-1]) + runs[i+1].text
			continue
		}
		for opener, closer := range bracketPairs {
			if next[0] == closer && strings.Count(runs[i].text, string(opener)) > strings.Count(runs[i].text, string(closer)) {
				runs[i].text += string(closer)
				runs[i+1].text = string(next[1:])
				break
			}
		}
	}
}
