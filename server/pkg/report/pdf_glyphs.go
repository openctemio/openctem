package report

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"
)

// ErrUnrenderable reports that the PDF writer could not draw the report. The
// message names the part of the report it stopped on.
var ErrUnrenderable = errors.New("the PDF could not be drawn")

// replacementRune stands in for a character the report font cannot draw. It is
// in DejaVu Sans; '?' is the fallback if a font without it is ever embedded.
const replacementRune = '\uFFFD'

// pdfGlyphs is the set of basic-plane characters every embedded report font
// style can draw. The PDF writer only handles the basic plane: a character
// above U+FFFF (an emoji, for example) made it panic, and a basic-plane
// character the font lacks prints as an empty box.
var (
	pdfGlyphsOnce sync.Once
	pdfGlyphs     []bool
	pdfFallback   = replacementRune
)

func loadPDFGlyphs() {
	var covered []bool
	for _, font := range [][]byte{fontRegular, fontBold, fontItalic} {
		set := cmapCoverage(font)
		if set == nil {
			// A font we cannot read: trust it for the basic plane, still
			// replace what the writer cannot handle at all.
			continue
		}
		if covered == nil {
			covered = set
			continue
		}
		for i := range covered {
			covered[i] = covered[i] && set[i]
		}
	}
	pdfGlyphs = covered
	if covered != nil && !covered[replacementRune] {
		pdfFallback = '?'
	}
}

// pdfText prepares text for the PDF writer: every character the report font
// can draw is kept as is; any other character is replaced by U+FFFD, so the
// report still renders and the reader sees that something was there. Line
// breaks and tabs are kept. Emoji presentation selectors and zero-width
// joiners, which only shape the character before them, are dropped when the
// font has no glyph for them.
func pdfText(s string) string {
	pdfGlyphsOnce.Do(loadPDFGlyphs)
	clean := true
	for _, r := range s {
		if !pdfDrawable(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case pdfDrawable(r):
			b.WriteRune(r)
		case r == '\u200D' || (r >= '\uFE00' && r <= '\uFE0F'):
			// shaping only; nothing to show
		default:
			b.WriteRune(pdfFallback)
		}
	}
	return b.String()
}

func pdfDrawable(r rune) bool {
	switch {
	case r == '\n' || r == '\t' || r == '\r':
		return true
	case r < 0x20 || r == 0x7F || r == utf8.RuneError:
		return false
	case r > 0xFFFF:
		return false
	case pdfGlyphs == nil:
		return true
	default:
		return pdfGlyphs[r]
	}
}

// cmapCoverage reads a TrueType font's Unicode BMP cmap (format 4) and returns
// which basic-plane characters map to a glyph. It returns nil if the table is
// missing or malformed.
func cmapCoverage(font []byte) []bool {
	u16 := func(off int) (int, bool) {
		if off < 0 || off+2 > len(font) {
			return 0, false
		}
		return int(binary.BigEndian.Uint16(font[off:])), true
	}
	u32 := func(off int) (int, bool) {
		if off < 0 || off+4 > len(font) {
			return 0, false
		}
		return int(binary.BigEndian.Uint32(font[off:])), true
	}

	numTables, ok := u16(4)
	if !ok {
		return nil
	}
	cmap := -1
	for i := 0; i < numTables; i++ {
		rec := 12 + 16*i
		if rec+16 > len(font) {
			return nil
		}
		if string(font[rec:rec+4]) == "cmap" {
			cmap, _ = u32(rec + 8)
			break
		}
	}
	if cmap < 0 {
		return nil
	}
	nSub, ok := u16(cmap + 2)
	if !ok {
		return nil
	}
	sub := -1
	for i := 0; i < nSub; i++ {
		rec := cmap + 4 + 8*i
		platform, ok1 := u16(rec)
		encoding, ok2 := u16(rec + 2)
		off, ok3 := u32(rec + 4)
		if !ok1 || !ok2 || !ok3 {
			return nil
		}
		if format, _ := u16(cmap + off); format != 4 {
			continue
		}
		if (platform == 3 && encoding == 1) || platform == 0 {
			sub = cmap + off
			break
		}
	}
	if sub < 0 {
		return nil
	}

	segX2, ok := u16(sub + 6)
	if !ok || segX2 == 0 {
		return nil
	}
	ends := sub + 14
	starts := ends + segX2 + 2
	deltas := starts + segX2
	ranges := deltas + segX2
	covered := make([]bool, 0x10000)
	for seg := 0; seg < segX2/2; seg++ {
		end, ok1 := u16(ends + 2*seg)
		start, ok2 := u16(starts + 2*seg)
		delta, ok3 := u16(deltas + 2*seg)
		rangeOff, ok4 := u16(ranges + 2*seg)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return nil
		}
		for c := start; c <= end && c <= 0xFFFF; c++ {
			glyph := 0
			if rangeOff == 0 {
				glyph = (c + delta) & 0xFFFF
			} else {
				g, ok := u16(ranges + 2*seg + rangeOff + 2*(c-start))
				if !ok {
					return nil
				}
				if g != 0 {
					glyph = (g + delta) & 0xFFFF
				}
			}
			if glyph != 0 {
				covered[c] = true
			}
		}
	}
	return covered
}

// pdfPanicHook lets a test make the writer fail at a given stage.
var pdfPanicHook func(stage string)

// recoverPDF turns a panic inside the PDF writer into ErrUnrenderable naming
// the part of the report that was being drawn, so a report never stays half
// made and the person learns where to look.
func recoverPDF(stage *string, err *error) {
	r := recover()
	if r == nil {
		return
	}
	where := *stage
	if where == "" {
		where = "the report"
	}
	*err = fmt.Errorf("%w at %s; choose HTML or JSON, or edit that text and generate again", ErrUnrenderable, where)
}
