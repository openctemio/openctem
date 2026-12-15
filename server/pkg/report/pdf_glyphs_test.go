package report

import (
	"errors"
	"strings"
	"testing"
)

// A finding written with an emoji (outside the basic plane, not in the report
// font) used to stop the whole PDF with an index-out-of-range panic in the
// PDF writer. Every field must render, with the character replaced.
func TestGeneratePDF_CharactersOutsideTheFontRender(t *testing.T) {
	in := sampleReportInput()
	in.Campaign.Name = "Perimeter \U0001F512 review"
	in.Campaign.Description = "Scope \U0001F680 and \u2603\uFE0F"
	in.Findings[0].Title = "Login \U0001F512 bypass"
	in.Findings[0].Description = "Steps \U0001F9EA with **bold \U0001F525** and `code \U0001F41B`"
	in.Findings[0].Steps = []string{"Open \U0001F310 the page"}
	in.Findings[0].POC = "curl \U0001F4A5 -k"
	in.Findings[0].References = []string{"https://example.com/\U0001F517"}
	in.Findings[0].Targets = []string{"app.example.com \U0001F3AF"}
	in.Campaign.Team[0].Name = "Alice \U0001F469\u200D\U0001F4BB"
	in.IncludePOC = true

	data, err := GeneratePDF(in)
	if err != nil {
		t.Fatalf("GeneratePDF: %v", err)
	}
	if !strings.HasPrefix(string(data), "%PDF") {
		t.Fatalf("not a PDF")
	}
}

func TestPDFText_KeepsWhatWasWritten(t *testing.T) {
	cases := map[string]string{
		"plain ASCII":                    "plain ASCII",
		"Tiếng Việt có dấu":              "Tiếng Việt có dấu",
		"line\nbreak\ttab":               "line\nbreak\ttab",
		"lock \U0001F512 here":           "lock [lock] here",
		"snow \u2603\uFE0F":              "snow \u2603",
		"dev \U0001F469\u200D\U0001F4BB": "dev [woman, personal computer]",
		"hi \U0001F44B\U0001F3FD":        "hi [waving hand sign, skin tone 4]",
		"from \U0001F1FB\U0001F1F3 team": "from [flag VN] team",
		"bell\a":                         "bell\uFFFD",
		"override \u202Eabc\u202C":       "override abc",
		"\u4E2D\u6587 title":             "\uFFFD\uFFFD title",
	}
	for in, want := range cases {
		if got := pdfText(in); got != want {
			t.Errorf("pdfText(%q) = %q, want %q", in, got, want)
		}
	}
}

// The seeded report that printed rows of marks: a finding titled in Arabic, a
// team member with an Arabic name, emoji in the text. Nothing of it may be
// replaced by the mark, in any style the report uses.
func TestRenderPDF_ArabicAndEmojiPrint(t *testing.T) {
	const arabic = "\u062B\u063A\u0631\u0629 \u062D\u0642\u0646 \u0641\u064A \u0635\u0641\u062D\u0629 \u0627\u0644\u062F\u062E\u0648\u0644"
	in := sampleReportInput()
	in.Watermark = arabic // the footer is italic, which has no Arabic glyphs
	in.Campaign.Description = "> " + arabic + "\n\n**" + arabic + "** and *" + arabic + "* \U0001F680"
	in.Campaign.Team[0].Name = "\u0645\u062D\u0645\u062F \u0627\u0644\u0623\u062D\u0645\u062F"
	in.Findings[0].Title = arabic + " \U0001F512"
	in.Findings[0].Description = strings.Repeat(arabic+" (CVE-2026-0001) 12.5 ", 30)
	in.Findings[1].Title = "\u05E2\u05D1\u05E8\u05D9\u05EA: \u05E9\u05D5\u05E8\u05EA \u05D1\u05D3\u05D9\u05E7\u05D4"

	doc, data, err := renderPDF(in)
	if err != nil {
		t.Fatalf("renderPDF: %v", err)
	}
	if !strings.HasPrefix(string(data), "%PDF") {
		t.Fatalf("not a PDF")
	}
	if got := doc.note.scriptNames(); len(got) != 0 {
		t.Errorf("letters replaced by the mark in %v, want none", got)
	}
	if doc.note.symbols == 0 {
		t.Errorf("the emoji were not written as names")
	}
	for _, style := range []string{"", "B", "I"} {
		doc.SetFontStyle(style)
		text, restore := doc.prepare(arabic)
		if strings.ContainsRune(text, replacementRune) {
			t.Errorf("style %q: Arabic prepared as %q", style, text)
		}
		if !styleDraws(doc.style, text) && style == doc.style {
			// prepare must have moved the writer to a style that draws it.
			t.Logf("style %q falls back to regular", style)
		}
		restore()
	}
	if styleDraws("I", arabic) {
		t.Skip("the italic font now draws Arabic; the regular fallback is no longer exercised")
	}
}

// A script the font truly lacks still prints its mark, and the report says
// which script it was and where the full text is: nothing vanishes silently.
func TestRenderPDF_NamesTheScriptsItCouldNotPrint(t *testing.T) {
	in := sampleReportInput()
	in.Findings[0].Title = "\u4E2D\u6587\u6807\u9898 and \u0E44\u0E17\u0E22"
	doc, _, err := renderPDF(in)
	if err != nil {
		t.Fatalf("renderPDF: %v", err)
	}
	got := strings.Join(doc.note.scriptNames(), ",")
	if got != "Han,Thai" {
		t.Errorf("unprinted scripts = %q, want Han,Thai", got)
	}

	plain, _, err := renderPDF(sampleReportInput())
	if err != nil {
		t.Fatalf("renderPDF: %v", err)
	}
	if len(plain.note.scripts) != 0 || plain.note.symbols != 0 {
		t.Errorf("a plain report reports unprinted text: %+v", plain.note)
	}
}

// If the PDF writer still stops on something, the caller gets an error that
// names the finding, never a panic that leaves the report half made.
func TestGeneratePDF_WriterFailureNamesTheFinding(t *testing.T) {
	in := sampleReportInput()
	in.Findings[1].Title = "The second finding"
	pdfPanicHook = func(stage string) {
		if strings.Contains(stage, "The second finding") {
			panic("index out of range [128274] with length 65536")
		}
	}
	defer func() { pdfPanicHook = nil }()

	_, err := GeneratePDF(in)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !errors.Is(err, ErrUnrenderable) {
		t.Errorf("error %v is not ErrUnrenderable", err)
	}
	if !strings.Contains(err.Error(), "The second finding") {
		t.Errorf("error %q does not name the finding", err)
	}
	if strings.Contains(err.Error(), "index out of range") {
		t.Errorf("error %q leaks the internal panic", err)
	}
}
