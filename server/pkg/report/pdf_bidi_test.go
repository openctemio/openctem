package report

import (
	"testing"
)

func drawsAll(rune) bool { return true }

func TestShapeArabic_JoinsLetters(t *testing.T) {
	cases := map[string]string{
		// seen, lam+alef ligature (joined to the seen), meem alone after the alef
		"\u0633\u0644\u0627\u0645": "\uFEB3\uFEFC\uFEE1",
		// three joining letters: initial, medial, final forms
		"\u0628\u064A\u062A": "\uFE91\uFEF4\uFE96",
		// a mark between two letters does not break the join
		"\u0628\u064E\u062A": "\uFE91\u064E\uFE96",
		// dal joins only to the letter before it; the next letter starts anew
		"\u0645\u062F\u0645": "\uFEE3\uFEAA\uFEE1",
		// a zero-width non-joiner keeps two letters apart
		"\u0628\u200C\u0628": "\uFE8F\u200C\uFE8F",
		"plain":              "plain",
	}
	for in, want := range cases {
		if got := shapeArabic(in, drawsAll); got != want {
			t.Errorf("shapeArabic(%+q) = %+q, want %+q", in, got, want)
		}
	}
	// A form the font lacks leaves the letter as written.
	if got := shapeArabic("\u0628\u064A", func(rune) bool { return false }); got != "\u0628\u064A" {
		t.Errorf("shapeArabic without forms = %+q", got)
	}
}

// Hebrew letters stand in for any right-to-left script: abg / dhw / zx.
func TestVisualLine_OrdersEachLineForThePage(t *testing.T) {
	const abg, dhw, zx = "\u05D0\u05D1\u05D2", "\u05D3\u05D4\u05D5", "\u05D6\u05D7"
	const gba, whd, xz = "\u05D2\u05D1\u05D0", "\u05D5\u05D4\u05D3", "\u05D7\u05D6"
	cases := map[string]string{
		"plain text":                         "plain text",
		"abc " + abg + " def":                "abc " + gba + " def",
		"1. " + abg + " (client) - a@b.test": "1. " + gba + " (client) - a@b.test",
		"see " + abg + " (" + dhw + "), ok":  "see (" + whd + ") " + gba + ", ok",
		"price 10 " + abg + ".":              "price 10 " + gba + ".",
		// only right-to-left script: the line runs right to left, the number
		// keeps its digits in order and the full stop ends the line on the left
		abg + " (" + dhw + ") 12.5 " + zx + "!": "!" + xz + " 12.5 (" + whd + ") " + gba,
		abg + " " + dhw + ".":                   "." + whd + " " + gba,
	}
	for in, want := range cases {
		if got := visualLine(in, paragraphDirection(in)); got != want {
			t.Errorf("visualLine(%+q)\n got %+q\nwant %+q", in, got, want)
		}
	}
}
