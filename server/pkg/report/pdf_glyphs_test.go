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

func TestPDFText_ReplacesOnlyWhatTheFontCannotDraw(t *testing.T) {
	cases := map[string]string{
		"plain ASCII":                    "plain ASCII",
		"Tiếng Việt có dấu":              "Tiếng Việt có dấu",
		"line\nbreak\ttab":               "line\nbreak\ttab",
		"lock \U0001F512 here":           "lock \uFFFD here",
		"snow \u2603\uFE0F":              "snow \u2603\uFE0F",
		"dev \U0001F469\u200D\U0001F4BB": "dev \uFFFD\u200D\uFFFD",
		"bell\a":                         "bell\uFFFD",
	}
	for in, want := range cases {
		if got := pdfText(in); got != want {
			t.Errorf("pdfText(%q) = %q, want %q", in, got, want)
		}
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
