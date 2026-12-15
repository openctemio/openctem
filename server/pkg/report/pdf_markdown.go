package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/go-pdf/fpdf"

	"github.com/openctemio/openctem/server/pkg/report/markdown"
)

// PDF rendering of finding Markdown: paragraphs, headings, lists, quotes,
// code blocks, bold/italic/code and evidence images. The current font family
// is kept (only style and size change), so this works with whichever font the
// report is set in.

const mdLineHeight = 5.0

// markdownField writes a labeled Markdown section, like findingField.
func markdownField(pdf *pdfDoc, label, value string, images map[string]markdown.Image) {
	if strings.TrimSpace(value) == "" {
		return
	}
	pdf.SetFontStyle("B")
	pdf.SetFontSize(10)
	pdf.SetTextColor(80, 80, 80)
	pdf.CellFormat(0, 6, label, "", 1, "L", false, 0, "")
	writeMarkdown(pdf, value, images)
}

// writeMarkdown writes Markdown as body text.
func writeMarkdown(pdf *pdfDoc, md string, images map[string]markdown.Image) {
	pdf.SetFontSize(10)
	pdf.SetTextColor(40, 40, 40)
	for _, blk := range markdown.Parse(md) {
		pdf.SetFontStyle("")
		switch blk.Kind {
		case markdown.Code:
			pdf.SetFillColor(243, 244, 246)
			pdf.SetFontSize(9)
			pdf.MultiCell(0, mdLineHeight, blk.Text, "", "L", true)
			pdf.SetFontSize(10)
			continue
		case markdown.Heading:
			writeInlines(pdf, blk.Inlines, images, "B")
		case markdown.Bullet:
			pdf.Write(mdLineHeight, "•  ")
			writeInlines(pdf, blk.Inlines, images, "")
		case markdown.Numbered:
			pdf.Write(mdLineHeight, blk.Text+"  ")
			writeInlines(pdf, blk.Inlines, images, "")
		case markdown.Quote:
			writeInlines(pdf, blk.Inlines, images, "I")
		default:
			writeInlines(pdf, blk.Inlines, images, "")
		}
		pdf.Ln(mdLineHeight + 1)
	}
	pdf.SetFontStyle("")
}

func writeInlines(pdf *pdfDoc, in []markdown.Inline, images map[string]markdown.Image, baseStyle string) {
	if inlinesHaveRTL(in) {
		writeInlinesRTL(pdf, in, images, baseStyle)
		return
	}
	for _, s := range in {
		switch {
		case s.Break:
			pdf.Ln(mdLineHeight)
		case s.Image != "":
			if img, ok := images[s.Image]; ok && len(img.Data) > 0 {
				writeImage(pdf, img)
			} else {
				pdf.SetFontStyle(baseStyle)
				pdf.Write(mdLineHeight, "["+s.Text+"]")
			}
		case s.Link != "":
			pdf.SetFontStyle(baseStyle)
			text := s.Text
			if markdown.SafeLink(s.Link) && s.Link != s.Text {
				text += " (" + s.Link + ")"
			}
			pdf.Write(mdLineHeight, text)
		default:
			// The embedded font has regular, bold and italic: bold wins.
			style := baseStyle
			switch {
			case s.Bold:
				style = "B"
			case s.Italic && style == "":
				style = "I"
			}
			pdf.SetFontStyle(style)
			if s.Code {
				pdf.SetTextColor(150, 30, 60)
			}
			pdf.Write(mdLineHeight, s.Text)
			if s.Code {
				pdf.SetTextColor(40, 40, 40)
			}
		}
	}
	pdf.SetFontStyle("")
}

func inlinesHaveRTL(in []markdown.Inline) bool {
	for _, s := range in {
		if hasRTL(s.Text) {
			return true
		}
	}
	return false
}

// writeInlinesRTL writes a block that holds right-to-left text. Its text is
// wrapped and ordered line by line as one piece (a line that changes style
// midway cannot be put in visual order by the writer), so the block prints in
// its base style: every word is kept, bold and italic inside it are not
// shown. Line breaks and images stay where they are.
func writeInlinesRTL(pdf *pdfDoc, in []markdown.Inline, images map[string]markdown.Image, baseStyle string) {
	var text strings.Builder
	fresh := false // the cursor already sits on a new line
	flush := func() {
		if text.Len() == 0 {
			return
		}
		pdf.SetFontStyle(baseStyle)
		x := pdf.GetX()
		pdf.MultiCell(0, mdLineHeight, text.String(), "", "L", false)
		pdf.SetX(x)
		text.Reset()
		fresh = true
	}
	for _, s := range in {
		switch {
		case s.Break:
			flush()
			if !fresh {
				pdf.Ln(mdLineHeight)
			}
			fresh = false
		case s.Image != "":
			if img, ok := images[s.Image]; ok && len(img.Data) > 0 {
				flush()
				left, _, _, _ := pdf.GetMargins()
				pdf.SetX(left)
				writeImage(pdf, img)
				fresh = true
			} else {
				text.WriteString("[" + s.Text + "]")
			}
		case s.Link != "":
			text.WriteString(s.Text)
			if markdown.SafeLink(s.Link) && s.Link != s.Text {
				text.WriteString(" (" + s.Link + ")")
			}
		default:
			text.WriteString(s.Text)
		}
	}
	flush()
	if fresh {
		// The caller ends the block with a line feed from the last line of
		// text: step back onto it.
		left, _, _, _ := pdf.GetMargins()
		pdf.SetXY(left, pdf.GetY()-mdLineHeight)
	}
	pdf.SetFontStyle("")
}

// writeImage places an evidence image on its own line, scaled to the content
// width (96 dpi natural size), on a new page when it does not fit.
func writeImage(pdf *pdfDoc, img markdown.Image) {
	imageType := map[string]string{"image/png": "PNG", "image/jpeg": "JPG", "image/gif": "GIF"}[img.ContentType]
	if imageType == "" || img.Width <= 0 || img.Height <= 0 {
		return
	}
	left, _, right, bottom := pdf.GetMargins()
	pageW, pageH := pdf.GetPageSize()
	maxW := pageW - left - right
	w := float64(img.Width) * 25.4 / 96
	if w > maxW {
		w = maxW
	}
	h := w * float64(img.Height) / float64(img.Width)
	if maxH := pageH * 0.6; h > maxH {
		h = maxH
		w = h * float64(img.Width) / float64(img.Height)
	}
	if pdf.GetX() > left+0.1 {
		pdf.Ln(mdLineHeight)
	}
	if pdf.GetY()+h > pageH-bottom {
		pdf.AddPage()
	}
	sum := sha256.Sum256(img.Data)
	name := "evidence-" + hex.EncodeToString(sum[:8])
	opts := fpdf.ImageOptions{ImageType: imageType}
	if info := pdf.GetImageInfo(name); info == nil {
		pdf.RegisterImageOptionsReader(name, opts, bytes.NewReader(img.Data))
	}
	if pdf.Err() {
		// A corrupt image must not fail the whole report.
		pdf.ClearError()
		return
	}
	pdf.ImageOptions(name, left, pdf.GetY(), w, h, true, opts, 0, "")
	pdf.Ln(1)
}
