package report

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/runenames"
)

// ErrUnrenderable reports that the PDF writer could not draw the report. The
// message names the part of the report it stopped on.
var ErrUnrenderable = errors.New("the PDF could not be drawn")

// replacementRune stands in for a letter the report font cannot draw. It is
// in DejaVu Sans; '?' is the fallback if a font without it is ever embedded.
const replacementRune = '\uFFFD'

// The report font has three styles, and they do not cover the same
// characters: regular and bold draw Arabic, oblique does not. pdfGlyphs holds
// the basic-plane coverage of each style (regular, bold, italic), read from
// the font's cmap. The PDF writer only handles the basic plane: a character
// above U+FFFF (an emoji, for example) made it panic.
var (
	pdfGlyphsOnce sync.Once
	pdfGlyphs     [3][]bool
	pdfFallback   = replacementRune
)

const (
	styleRegular = iota
	styleBold
	styleItalic
)

func loadPDFGlyphs() {
	for i, font := range [][]byte{fontRegular, fontBold, fontItalic} {
		// A font we cannot read stays nil: trusted for the basic plane.
		pdfGlyphs[i] = cmapCoverage(font)
	}
	if regular := pdfGlyphs[styleRegular]; len(regular) > replacementRune && !regular[replacementRune] {
		pdfFallback = '?'
	}
}

func styleIndex(style string) int {
	switch {
	case strings.Contains(style, "B"):
		return styleBold
	case strings.Contains(style, "I"):
		return styleItalic
	default:
		return styleRegular
	}
}

// styleDraws reports whether the given font style has a glyph for every
// character of s. Text is prepared against the regular style (the widest);
// a bold or italic run the style cannot draw is set in regular instead.
func styleDraws(style string, s string) bool {
	pdfGlyphsOnce.Do(loadPDFGlyphs)
	set := pdfGlyphs[styleIndex(style)]
	if set == nil {
		return true
	}
	for _, r := range s {
		if r >= 0x20 && r <= 0xFFFF && !set[r] {
			return false
		}
	}
	return true
}

// unprinted collects what a report's text held that the PDF could not draw as
// written, so the report can say so instead of leaving bare marks.
type unprinted struct {
	scripts map[string]int // letters replaced by the mark, by script
	symbols int            // emoji and symbols written as their names
}

func (u *unprinted) letter(r rune) {
	if u == nil {
		return
	}
	if u.scripts == nil {
		u.scripts = map[string]int{}
	}
	u.scripts[scriptOf(r)]++
}

func (u *unprinted) symbol() {
	if u != nil {
		u.symbols++
	}
}

// scriptNames lists the scripts whose letters were replaced, sorted.
func (u *unprinted) scriptNames() []string {
	names := make([]string, 0, len(u.scripts))
	for name := range u.scripts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func scriptOf(r rune) string {
	for name, table := range unicode.Scripts {
		if name != "Common" && name != "Inherited" && unicode.Is(table, r) {
			return strings.ReplaceAll(name, "_", " ")
		}
	}
	return "other scripts"
}

// pdfText prepares text for the PDF writer; see cleanPDFText.
func pdfText(s string) string { return cleanPDFText(s, nil) }

// cleanPDFText prepares text for the PDF writer, never dropping what a person
// wrote:
//   - a character the report font draws is kept as is;
//   - an emoji or symbol it cannot draw is written as its Unicode name in
//     square brackets ("[rocket]"), a sequence joined into one bracket;
//   - a letter of a script the font lacks becomes U+FFFD and is counted in
//     note, so the report can name the scripts and point to the full text;
//   - joiners, variation selectors and direction marks, which only shape or
//     order the characters next to them, are dropped (shaping and ordering
//     have been done by then).
//
// Line breaks and tabs are kept.
func cleanPDFText(s string, note *unprinted) string {
	pdfGlyphsOnce.Do(loadPDFGlyphs)
	clean := true
	for _, r := range s {
		if !pdfDrawable(r) || isShapingOnly(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	named := false    // a "[name" bracket is open
	flagOpen := false // the last name written was a regional indicator
	closeName := func() {
		if named {
			b.WriteByte(']')
			named, flagOpen = false, false
		}
	}
	for _, r := range s {
		switch {
		case isShapingOnly(r):
			// nothing to show; an open emoji sequence continues
		case pdfDrawable(r):
			closeName()
			b.WriteRune(r)
		case r == utf8.RuneError:
			// The mark itself (or bytes that were not text): keep a mark.
			closeName()
			b.WriteRune(pdfFallback)
		case isRegionalIndicator(r):
			letter := 'A' + r - 0x1F1E6
			switch {
			case flagOpen:
				b.WriteRune(letter)
				flagOpen = false
			case named:
				b.WriteString(", flag ")
				b.WriteRune(letter)
				flagOpen = true
			default:
				b.WriteString("[flag ")
				b.WriteRune(letter)
				named, flagOpen = true, true
			}
			note.symbol()
		case isSymbolRune(r):
			if named {
				b.WriteString(", ")
			} else {
				b.WriteByte('[')
				named = true
			}
			flagOpen = false
			b.WriteString(symbolName(r))
			note.symbol()
		default:
			closeName()
			b.WriteRune(pdfFallback)
			if unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsNumber(r) {
				note.letter(r)
			}
		}
	}
	closeName()
	return b.String()
}

// isShapingOnly reports characters with no glyph of their own: joiners,
// variation selectors, direction marks, the byte order mark and emoji tags.
func isShapingOnly(r rune) bool {
	switch {
	case r == '\u200C' || r == '\u200D' || r == '\u200E' || r == '\u200F' || r == '\uFEFF':
		return true
	case r >= '\u202A' && r <= '\u202E', r >= '\u2066' && r <= '\u2069':
		return true
	case r >= '\uFE00' && r <= '\uFE0F', r >= 0xE0000 && r <= 0xE007F, r >= 0xE0100 && r <= 0xE01EF:
		return true
	}
	return false
}

func isRegionalIndicator(r rune) bool { return r >= 0x1F1E6 && r <= 0x1F1FF }

// isSymbolRune reports an emoji or other symbol (not a letter of a script).
func isSymbolRune(r rune) bool {
	return unicode.IsSymbol(r) || (r >= 0x1F000 && r <= 0x1FAFF)
}

// symbolName is the lower-case Unicode name of a symbol ("rocket").
func symbolName(r rune) string {
	name := strings.ToLower(runenames.Name(r))
	if name == "" || strings.HasPrefix(name, "<") {
		return fmt.Sprintf("U+%04X", r)
	}
	if tone, ok := strings.CutPrefix(name, "emoji modifier fitzpatrick type-"); ok {
		return "skin tone " + tone
	}
	return name
}

// pdfDrawable reports whether the regular report font draws r.
func pdfDrawable(r rune) bool {
	switch {
	case r == '\n' || r == '\t' || r == '\r':
		return true
	case r < 0x20 || r == 0x7F || r == utf8.RuneError:
		return false
	case r > 0xFFFF:
		return false
	case pdfGlyphs[styleRegular] == nil:
		return true
	default:
		return pdfGlyphs[styleRegular][r]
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
