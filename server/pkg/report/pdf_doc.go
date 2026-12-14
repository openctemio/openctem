package report

import (
	"strings"

	"github.com/go-pdf/fpdf"
)

// pdfDoc is the PDF writer of the report. Every piece of text goes through
// it, so no call can hand the writer a character it cannot draw:
//
//   - text is cleaned against the report font (cleanPDFText), and what could
//     not be printed as written is collected for the closing note;
//   - a bold or italic piece the style has no glyphs for is set in regular
//     (the regular style covers the most scripts);
//   - right-to-left text is shaped and put in visual order line by line.
type pdfDoc struct {
	*fpdf.Fpdf
	style string
	note  unprinted
}

func newPDFDoc() *pdfDoc {
	return &pdfDoc{Fpdf: fpdf.New("P", "mm", "A4", "")}
}

// SetFont tracks the style, which decides the glyphs available.
func (d *pdfDoc) SetFont(family, style string, size float64) {
	d.style = style
	d.Fpdf.SetFont(family, style, size)
}

// SetFontStyle tracks the style, which decides the glyphs available.
func (d *pdfDoc) SetFontStyle(style string) {
	d.style = style
	d.Fpdf.SetFontStyle(style)
}

// prepare shapes and cleans text for the writer and, when the current style
// cannot draw it, switches to regular until the returned func is called.
func (d *pdfDoc) prepare(s string) (text string, restore func()) {
	if hasRTL(s) {
		s = shapeArabic(s, pdfDrawable)
	}
	text = cleanPDFText(s, &d.note)
	restore = func() {}
	if d.style != "" && !styleDraws(d.style, text) {
		style := d.style
		d.Fpdf.SetFontStyle("")
		restore = func() { d.Fpdf.SetFontStyle(style) }
	}
	return text, restore
}

// CellFormat writes one line of text in a cell.
func (d *pdfDoc) CellFormat(w, h float64, txt, border string, ln int, align string, fill bool, link int, linkStr string) {
	text, restore := d.prepare(txt)
	defer restore()
	d.Fpdf.CellFormat(w, h, visualLine(text, paragraphDirection(text)), border, ln, align, fill, link, linkStr)
}

// MultiCell writes wrapped text. Text with a right-to-left script is wrapped
// here, in reading order, and each line is then put in visual order: handing
// the writer a whole paragraph already reversed would print its lines last
// to first.
func (d *pdfDoc) MultiCell(w, h float64, txt, border, align string, fill bool) {
	text, restore := d.prepare(txt)
	defer restore()
	if !hasRTL(text) {
		d.Fpdf.MultiCell(w, h, text, border, align, fill)
		return
	}
	x := d.GetX()
	if w == 0 {
		pageW, _ := d.GetPageSize()
		_, _, right, _ := d.GetMargins()
		w = pageW - right - x
	}
	for _, para := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		base := paragraphDirection(para)
		lines := d.SplitText(para, w)
		if len(lines) == 0 {
			lines = []string{""}
		}
		for _, line := range lines {
			d.SetX(x)
			d.Fpdf.MultiCell(w, h, visualLine(line, base), border, align, fill)
		}
	}
}

// Write writes flowing text from the current position.
func (d *pdfDoc) Write(h float64, txt string) {
	text, restore := d.prepare(txt)
	defer restore()
	d.Fpdf.Write(h, visualLine(text, paragraphDirection(text)))
}
