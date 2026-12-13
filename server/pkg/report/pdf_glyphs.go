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
	if len(covered) > replacementRune && !covered[replacementRune] {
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

// fontBytes reads big-endian integers from a font file, bounds-checked.
type fontBytes []byte

func (f fontBytes) u16(off int) (int, bool) {
	if off < 0 || off+2 > len(f) {
		return 0, false
	}
	return int(binary.BigEndian.Uint16(f[off:])), true
}

func (f fontBytes) u32(off int) (int, bool) {
	if off < 0 || off+4 > len(f) {
		return 0, false
	}
	return int(binary.BigEndian.Uint32(f[off:])), true
}

// cmapCoverage reads a TrueType font's Unicode BMP cmap (format 4) and returns
// which basic-plane characters map to a glyph. It returns nil if the table is
// missing or malformed.
func cmapCoverage(font []byte) []bool {
	f := fontBytes(font)
	sub := f.unicodeFormat4()
	if sub < 0 {
		return nil
	}
	return f.format4Coverage(sub)
}

// unicodeFormat4 returns the offset of the font's Unicode format 4 cmap
// subtable, or -1.
func (f fontBytes) unicodeFormat4() int {
	numTables, ok := f.u16(4)
	if !ok {
		return -1
	}
	cmap := -1
	for i := 0; i < numTables && 12+16*i+16 <= len(f); i++ {
		rec := 12 + 16*i
		if string(f[rec:rec+4]) == "cmap" {
			cmap, _ = f.u32(rec + 8)
			break
		}
	}
	if cmap < 0 {
		return -1
	}
	nSub, ok := f.u16(cmap + 2)
	if !ok {
		return -1
	}
	for i := 0; i < nSub; i++ {
		rec := cmap + 4 + 8*i
		platform, ok1 := f.u16(rec)
		encoding, ok2 := f.u16(rec + 2)
		off, ok3 := f.u32(rec + 4)
		if !ok1 || !ok2 || !ok3 {
			return -1
		}
		format, _ := f.u16(cmap + off)
		if format == 4 && ((platform == 3 && encoding == 1) || platform == 0) {
			return cmap + off
		}
	}
	return -1
}

// format4Coverage marks every character a format 4 subtable maps to a glyph.
func (f fontBytes) format4Coverage(sub int) []bool {
	segX2, ok := f.u16(sub + 6)
	if !ok || segX2 == 0 {
		return nil
	}
	ends := sub + 14
	starts := ends + segX2 + 2
	deltas := starts + segX2
	ranges := deltas + segX2
	covered := make([]bool, 0x10000)
	for seg := 0; seg < segX2/2; seg++ {
		end, ok1 := f.u16(ends + 2*seg)
		start, ok2 := f.u16(starts + 2*seg)
		delta, ok3 := f.u16(deltas + 2*seg)
		rangeOff, ok4 := f.u16(ranges + 2*seg)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return nil
		}
		for c := start; c <= end && c <= 0xFFFF; c++ {
			glyph, ok := f.format4Glyph(c, start, delta, rangeOff, ranges+2*seg)
			if !ok {
				return nil
			}
			covered[c] = glyph != 0
		}
	}
	return covered
}

// format4Glyph is the glyph id of character c in one format 4 segment.
func (f fontBytes) format4Glyph(c, start, delta, rangeOff, rangeOffPos int) (int, bool) {
	if rangeOff == 0 {
		return (c + delta) & 0xFFFF, true
	}
	g, ok := f.u16(rangeOffPos + rangeOff + 2*(c-start))
	if !ok || g == 0 {
		return 0, ok
	}
	return (g + delta) & 0xFFFF, true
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
