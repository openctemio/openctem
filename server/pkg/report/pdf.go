package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/pkg/report/markdown"
)

// The report font is DejaVu Sans, embedded (subset into each PDF): Latin
// (Vietnamese included), Greek, Cyrillic, Hebrew and Arabic print as written
// (right-to-left text is shaped and ordered in pdf_bidi.go). The core PDF
// fonts only cover cp1252. All text reaches the writer through pdfDoc.
// License: fonts/LICENSE-DejaVu.txt.
const pdfFont = "DejaVu"

var (
	//go:embed fonts/DejaVuSans.ttf
	fontRegular []byte
	//go:embed fonts/DejaVuSans-Bold.ttf
	fontBold []byte
	//go:embed fonts/DejaVuSans-Oblique.ttf
	fontItalic []byte
)

// GeneratePDF renders a pentest report as a PDF directly from the structured
// report data — pure Go, no headless browser. The layout mirrors the sections
// of the HTML report (engagement details, team, summary, findings).
func GeneratePDF(input ReportInput) ([]byte, error) {
	_, out, err := renderPDF(input)
	return out, err
}

// renderPDF draws the report and also returns the writer, which knows what
// text could not be printed as written.
func renderPDF(input ReportInput) (pdf *pdfDoc, out []byte, err error) {
	// stage names the part being drawn, for the error if the writer stops.
	stage := "the title page"
	defer recoverPDF(&stage, &err)
	at := func(where string) {
		stage = where
		if pdfPanicHook != nil {
			pdfPanicHook(where)
		}
	}

	pdf = newPDFDoc()
	pdf.SetMargins(15, 15, 15)
	pdf.SetAutoPageBreak(true, 18)
	pdf.AddUTF8FontFromBytes(pdfFont, "", fontRegular)
	pdf.AddUTF8FontFromBytes(pdfFont, "B", fontBold)
	pdf.AddUTF8FontFromBytes(pdfFont, "I", fontItalic)
	if err := pdf.Error(); err != nil {
		return pdf, nil, fmt.Errorf("failed to load the report font: %w", err)
	}

	classification := strings.ToUpper(strings.TrimSpace(input.Classification))
	if classification == "" {
		classification = "INTERNAL"
	}

	// Footer: classification + optional watermark + page number on every page.
	pdf.SetFooterFunc(func() {
		pdf.SetY(-15)
		pdf.SetFont(pdfFont, "I", 8)
		pdf.SetTextColor(140, 140, 140)
		foot := classification
		if strings.TrimSpace(input.Watermark) != "" {
			foot += "  -  " + input.Watermark
		}
		pdf.CellFormat(0, 6, foot, "", 0, "L", false, 0, "")
		pdf.CellFormat(0, 6, fmt.Sprintf("Page %d", pdf.PageNo()), "", 0, "R", false, 0, "")
	})

	pdf.AddPage()

	// Title block.
	pdf.SetFont(pdfFont, "B", 22)
	pdf.SetTextColor(20, 20, 20)
	pdf.MultiCell(0, 10, input.TypeLabel(), "", "L", false)
	if input.Campaign.Name != "" {
		pdf.SetFont(pdfFont, "B", 14)
		pdf.SetTextColor(70, 70, 70)
		pdf.MultiCell(0, 8, input.Campaign.Name, "", "L", false)
	}
	pdf.SetFont(pdfFont, "", 10)
	pdf.SetTextColor(120, 120, 120)
	pdf.CellFormat(0, 6, fmt.Sprintf("Classification: %s     Generated: %s",
		classification, input.GeneratedAt.Format("2006-01-02 15:04 MST")), "", 1, "L", false, 0, "")
	pdf.Ln(4)

	// Engagement details.
	at("the engagement details")
	sectionHeading(pdf, "Engagement Details")
	for _, row := range [][2]string{
		{"Client", input.Campaign.ClientName},
		{"Contact", input.Campaign.ClientContact},
		{"Targets", input.Campaign.Type},
		{"Environment", input.Campaign.Environment},
		{"TLP", input.Campaign.TLP},
		{"Status", input.Campaign.Status},
		{"Start date", input.Campaign.StartDate},
		{"End date", input.Campaign.EndDate},
		{"Methodology", input.Campaign.Methodology},
	} {
		if strings.TrimSpace(row[1]) != "" {
			kvRow(pdf, row[0], row[1])
		}
	}
	if strings.TrimSpace(input.Campaign.Description) != "" {
		pdf.Ln(2)
		writeMarkdown(pdf, input.Campaign.Description, input.Images)
	}

	// Team.
	if len(input.Campaign.Team) > 0 {
		pdf.Ln(3)
		sectionHeading(pdf, "Team")
		for _, m := range input.Campaign.Team {
			line := m.Name
			if m.Role != "" {
				line += " (" + m.Role + ")"
			}
			if m.Email != "" {
				line += " - " + m.Email
			}
			bulletLine(pdf, line)
		}
	}

	// Summary stats.
	pdf.Ln(3)
	sectionHeading(pdf, "Summary")
	statsTable(pdf, input.Stats)

	// Findings.
	pdf.Ln(4)
	findingsSection(pdf, input, at)

	// Retest results.
	at("the retest results")
	if input.ShowRetests() {
		pdf.Ln(4)
		sectionHeading(pdf, fmt.Sprintf("Retest Results (%d)", len(input.Retests)))
		for _, rt := range input.Retests {
			line := fmt.Sprintf("%s  [%s]  -  %s", rt.FindingTitle, strings.ToUpper(rt.FindingSeverity), strings.ToUpper(rt.Status))
			if rt.TestedAt != "" {
				line += "  (" + rt.TestedAt + ")"
			}
			if rt.Environment != "" {
				line += "  " + rt.Environment
			}
			bulletLine(pdf, line)
			if strings.TrimSpace(rt.Notes) != "" {
				bodyText(pdf, rt.Notes)
			}
		}
	}

	// Methodology coverage.
	if len(input.Checklists) > 0 {
		pdf.Ln(4)
		sectionHeading(pdf, "Methodology Coverage")
		for _, c := range input.Checklists {
			name := c.Name
			if c.StandardVersion != "" {
				name += " (" + c.StandardVersion + ")"
			}
			bulletLine(pdf, fmt.Sprintf("%s: %.1f%% covered - %d passed, %d failed, %d not applicable, %d untested of %d",
				name, c.Counts.Coverage(), c.Counts.Passed, c.Counts.Failed, c.Counts.NotApplicable, c.Counts.Untested, c.Counts.Total))
			for _, it := range c.FailedItems {
				bodyText(pdf, "Failed: "+it.ID+" "+it.Title)
			}
		}
	}

	at("the note on text the PDF could not print")
	unprintedNote(pdf)

	at("the final assembly of the report")
	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return pdf, nil, fmt.Errorf("render pdf: %w", err)
	}
	return pdf, buf.Bytes(), nil
}

// unprintedNote closes the report by saying which text the PDF could not print
// as written, so a row of marks is never left unexplained and the reader
// knows where the full text is.
func unprintedNote(pdf *pdfDoc) {
	scripts, symbols := pdf.note.scriptNames(), pdf.note.symbols
	if len(scripts) == 0 && symbols == 0 {
		return
	}
	pdf.Ln(4)
	sectionHeading(pdf, "About the text in this PDF")
	if len(scripts) > 0 {
		bodyText(pdf, fmt.Sprintf("This PDF's font has no letters for: %s. Each such letter prints as %c.",
			strings.Join(scripts, ", "), pdfFallback))
	}
	if symbols > 0 {
		bodyText(pdf, "An emoji or symbol the font cannot draw is written as its name in square brackets, for example [rocket].")
	}
	bodyText(pdf, "The HTML and JSON versions of this report carry the text exactly as written.")
}

func sectionHeading(pdf *pdfDoc, text string) {
	pdf.SetFont(pdfFont, "B", 13)
	pdf.SetTextColor(30, 30, 30)
	pdf.CellFormat(0, 8, text, "", 1, "L", false, 0, "")
	x, y := pdf.GetX(), pdf.GetY()
	pdf.SetDrawColor(200, 200, 200)
	pdf.Line(x, y, x+180, y)
	pdf.Ln(2)
}

func kvRow(pdf *pdfDoc, label, value string) {
	pdf.SetFont(pdfFont, "B", 10)
	pdf.SetTextColor(80, 80, 80)
	pdf.CellFormat(38, 6, label, "", 0, "L", false, 0, "")
	pdf.SetFont(pdfFont, "", 10)
	pdf.SetTextColor(40, 40, 40)
	pdf.MultiCell(0, 6, value, "", "L", false)
}

func bulletLine(pdf *pdfDoc, text string) {
	pdf.SetFont(pdfFont, "", 10)
	pdf.SetTextColor(40, 40, 40)
	pdf.CellFormat(5, 6, "-", "", 0, "L", false, 0, "")
	pdf.MultiCell(0, 6, text, "", "L", false)
}

func bodyText(pdf *pdfDoc, text string) {
	pdf.SetFont(pdfFont, "", 10)
	pdf.SetTextColor(40, 40, 40)
	pdf.MultiCell(0, 5, text, "", "L", false)
}

func statsTable(pdf *pdfDoc, s StatsData) {
	cells := []struct {
		label   string
		count   int64
		r, g, b int
	}{
		{"Critical", s.Critical, 153, 27, 27},
		{"High", s.High, 194, 65, 12},
		{"Medium", s.Medium, 180, 130, 9},
		{"Low", s.Low, 21, 128, 61},
		{"Info", s.Info, 75, 85, 99},
	}
	w := 36.0
	for _, c := range cells {
		pdf.SetFillColor(c.r, c.g, c.b)
		pdf.SetTextColor(255, 255, 255)
		pdf.SetFont(pdfFont, "B", 10)
		pdf.CellFormat(w, 8, fmt.Sprintf("%s: %d", c.label, c.count), "", 0, "C", true, 0, "")
		pdf.CellFormat(2, 8, "", "", 0, "C", false, 0, "")
	}
	pdf.Ln(10)
	pdf.SetFont(pdfFont, "", 10)
	pdf.SetTextColor(40, 40, 40)
	pdf.MultiCell(0, 6, fmt.Sprintf("Total findings: %d     Remediation progress: %.0f%%     Avg CVSS: %.1f     Max CVSS: %.1f",
		s.Total, s.Progress, s.AvgCVSS, s.MaxCVSS), "", "L", false)
}

// findingsSection renders the detailed findings, or the compact listing of an
// executive summary. at names the part being drawn (for the error if the
// writer stops).
func findingsSection(pdf *pdfDoc, input ReportInput, at func(string)) {
	if input.ShowDetailedFindings() {
		sectionHeading(pdf, fmt.Sprintf("Findings (%d)", len(input.Findings)))
		if len(input.Findings) == 0 {
			bodyText(pdf, "No findings recorded for this campaign.")
		}
		for i, f := range input.Findings {
			at(fmt.Sprintf("finding %d %q", i+1, f.Title))
			renderFinding(pdf, i+1, f, input.IncludePOC, input.Images)
		}
	} else {
		// Executive summary: compact findings listing, no per-finding detail.
		sectionHeading(pdf, fmt.Sprintf("Findings Summary (%d)", len(input.Findings)))
		if len(input.Findings) == 0 {
			bodyText(pdf, "No findings recorded for this campaign.")
		}
		at("the findings summary")
		for i, f := range input.Findings {
			line := fmt.Sprintf("%d. %s  [%s]", i+1, f.Title, strings.ToUpper(f.Severity))
			if f.CVSSScore > 0 {
				line += fmt.Sprintf("  CVSS %.1f", f.CVSSScore)
			}
			bulletLine(pdf, line)
		}
	}
}

func renderFinding(pdf *pdfDoc, n int, f FindingData, includePOC bool, images map[string]markdown.Image) {
	pdf.Ln(3)

	// Severity badge + title.
	sr, sg, sb := severityRGB(f.Severity)
	sev := strings.ToUpper(f.Severity)
	if sev == "" {
		sev = "UNSPECIFIED"
	}
	pdf.SetFillColor(sr, sg, sb)
	pdf.SetTextColor(255, 255, 255)
	pdf.SetFont(pdfFont, "B", 9)
	pdf.CellFormat(28, 7, sev, "", 0, "C", true, 0, "")
	pdf.CellFormat(2, 7, "", "", 0, "L", false, 0, "")
	pdf.SetTextColor(20, 20, 20)
	pdf.SetFont(pdfFont, "B", 12)
	pdf.MultiCell(0, 7, fmt.Sprintf("%d. %s", n, f.Title), "", "L", false)

	// Meta line.
	meta := []string{}
	if f.Status != "" {
		meta = append(meta, "Status: "+f.Status)
	}
	if f.CVSSScore > 0 {
		meta = append(meta, fmt.Sprintf("CVSS: %.1f", f.CVSSScore))
	}
	if f.CVSSVector != "" {
		meta = append(meta, f.CVSSVector)
	}
	if f.CWE != "" {
		meta = append(meta, "CWE: "+f.CWE)
	}
	if f.CVE != "" {
		meta = append(meta, "CVE: "+f.CVE)
	}
	if f.OWASP != "" {
		meta = append(meta, "OWASP: "+f.OWASP)
	}
	if len(meta) > 0 {
		pdf.SetFont(pdfFont, "I", 9)
		pdf.SetTextColor(110, 110, 110)
		pdf.MultiCell(0, 5, strings.Join(meta, "   |   "), "", "L", false)
	}

	markdownField(pdf, "Description", f.Description, images)
	if len(f.Steps) > 0 {
		pdf.SetFont(pdfFont, "B", 10)
		pdf.SetTextColor(80, 80, 80)
		pdf.CellFormat(0, 6, "Steps to reproduce", "", 1, "L", false, 0, "")
		pdf.SetFont(pdfFont, "", 10)
		pdf.SetTextColor(40, 40, 40)
		for i, step := range f.Steps {
			pdf.CellFormat(8, 5, fmt.Sprintf("%d.", i+1), "", 0, "L", false, 0, "")
			writeMarkdown(pdf, step, images)
		}
	}
	markdownField(pdf, "Business impact", f.Impact, images)
	markdownField(pdf, "Technical impact", f.TechImpact, images)
	markdownField(pdf, "Remediation", f.Remediation, images)
	if includePOC {
		findingField(pdf, "Proof of concept", f.POC)
	}
	if len(f.Targets) > 0 {
		findingField(pdf, "Affected targets", strings.Join(f.Targets, ", "))
	}
	if len(f.References) > 0 {
		findingField(pdf, "References", strings.Join(f.References, "\n"))
	}
}

func findingField(pdf *pdfDoc, label, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	pdf.SetFont(pdfFont, "B", 10)
	pdf.SetTextColor(80, 80, 80)
	pdf.CellFormat(0, 6, label, "", 1, "L", false, 0, "")
	bodyText(pdf, value)
}

func severityRGB(severity string) (int, int, int) {
	switch strings.ToLower(severity) {
	case "critical":
		return 153, 27, 27
	case "high":
		return 194, 65, 12
	case "medium":
		return 180, 130, 9
	case "low":
		return 21, 128, 61
	case "info", "informational":
		return 75, 85, 99
	default:
		return 100, 100, 100
	}
}
