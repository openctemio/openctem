package aimask

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

const (
	// minPiece is the length from which a part of a value is removed wherever it
	// stands. A shorter value is removed as a word of its own.
	minPiece = 6
	// minSpread is minPiece for letters and digits with other characters between
	// them: a value on two lines, or written with spaces.
	minSpread = 8
	// minAnywhere is the length below which a value is removed only where it is
	// named: "=1", "'abc'".
	minAnywhere = 4
	// minWord is the shortest word of letters and digits that is remembered.
	minWord = 3
	// denseWord is the length from which a word of letters and digits is a key:
	// no part of it is an ordinary word.
	denseWord = 16
	// maxRead is how much of one answer is read, in bytes, with the real names
	// back in it. A text that goes past it is hidden whole, never cut, and Unread
	// tells the caller that the answer cannot be used.
	maxRead = 1 << 20
)

// beforeReading runs before a text is read. A test puts a failure or a delay there.
var beforeReading func()

// sentValues finds the values a model was given in what it wrote: a value in any
// case, a part of it, and a value written another way (writtenAs, readAs).
// An ordinary word that is a part of a value stays: it says little, and a gap in
// its place would say that the value holds it.
type sentValues struct {
	whole  []sentValue
	pieces map[[minPiece]rune]int
	spread map[[minSpread]rune]int
	// text holds the values one after another, dense the places in it that belong
	// to a key.
	text  []rune
	dense []bool
	// letters are the letters and digits of text, at their places in it.
	letters []int
	// seen counts the bytes read so far.
	seen int
	// ctx ends the search; stopped says that it did.
	ctx     context.Context
	stopped bool
}

// over reports that nobody waits for the search any more.
func (v *sentValues) over() bool {
	v.stopped = v.stopped || v.ctx != nil && v.ctx.Err() != nil
	return v.stopped
}

type sentValue struct {
	folded string
	runes  []rune
	// word: only as a word of its own. named: only where it is named.
	word, named bool
	// spread are the letters and digits of the whole value: with a gap in another
	// place it is still the value.
	spread []rune
}

func newSentValues(sent []string) *sentValues {
	if len(sent) == 0 {
		return nil
	}
	v := &sentValues{pieces: map[[minPiece]rune]int{}, spread: map[[minSpread]rune]int{}}
	seen := map[string]bool{}
	for _, s := range sent {
		if plainLink(s) || weaknessID.MatchString(s) {
			continue
		}
		for _, form := range writtenAs(s) {
			r := read(form)
			key := string(r.folded)
			if strings.TrimSpace(key) == "" || seen[key] {
				continue
			}
			seen[key] = true
			n := len(r.folded)
			w := sentValue{folded: key, runes: r.folded, word: n < minPiece || oneWord(r.raw), named: n < minWord || n < minAnywhere && !lettersAndDigits(r.raw)}
			at := r.letters()
			letters := make([]rune, len(at))
			for i, p := range at {
				letters[i] = r.folded[p]
			}
			if anyGap(letters) {
				w.spread = letters
			}
			v.whole = append(v.whole, w)
			v.add(r)
		}
	}
	sort.SliceStable(v.whole, func(i, j int) bool { return len(v.whole[i].runes) > len(v.whole[j].runes) })
	return v
}

// anyGap reports letters and digits that are the value also when they are written
// with other gaps. Words anyone writes are not ("the username"), and neither is a
// short name with a number ("TLS 1.1").
func anyGap(letters []rune) bool {
	changes := 0
	for i := 1; i < len(letters); i++ {
		if unicode.IsDigit(letters[i]) != unicode.IsDigit(letters[i-1]) {
			changes++
		}
	}
	switch {
	case len(letters) < 4:
		return false
	case len(letters) < minPiece:
		return changes > 1
	case changes > 0:
		return true
	}
	return len(letters) >= minSpread && !ordinaryWords(letters)
}

func (v *sentValues) add(r reading) {
	at := len(v.text)
	v.text = append(v.text, r.raw...)
	v.dense = append(v.dense, denseParts(r.raw)...)
	for i := 0; i+minPiece <= len(r.folded); i++ {
		key := [minPiece]rune(r.folded[i : i+minPiece])
		if _, ok := v.pieces[key]; !ok {
			v.pieces[key] = at + i
		}
	}
	first := len(v.letters)
	var folded []rune
	for i, c := range r.folded {
		if letterOrDigit(c) {
			folded, v.letters = append(folded, c), append(v.letters, at+i)
		}
	}
	for i := 0; i+minSpread <= len(folded); i++ {
		key := [minSpread]rune(folded[i : i+minSpread])
		if _, ok := v.spread[key]; !ok {
			v.spread[key] = first + i
		}
	}
}

// remove replaces what is found in text, and what the shared redactor recognizes
// on top. Without values text is returned as it is.
func (v *sentValues) remove(text string) string {
	if v == nil || text == "" {
		return text
	}
	if v.seen += len(text); v.seen > maxRead {
		return safetext.RedactionPlaceholder
	}
	// SECURITY: whoever recovers a panic logs its value, which can quote the text.
	// The place of the failure stays in the stack.
	defer func() {
		if recover() != nil {
			panic("aimask: an answer was not read")
		}
	}()
	if beforeReading != nil {
		beforeReading()
	}
	var found [][2]int
	for _, r := range readAs(text) {
		found = append(found, v.find(r)...)
	}
	if v.over() {
		return safetext.RedactionPlaceholder
	}
	if len(found) > 0 {
		slices.SortFunc(found, func(a, b [2]int) int { return a[0] - b[0] })
		var b strings.Builder
		pos := 0
		for i := 0; i < len(found); {
			from, to := found[i][0], found[i][1]
			for i++; i < len(found) && found[i][0] <= to; i++ {
				to = max(to, found[i][1])
			}
			b.WriteString(text[pos:from])
			b.WriteString(safetext.RedactionPlaceholder)
			pos = to
		}
		b.WriteString(text[pos:])
		text = b.String()
	}
	return safetext.RedactSecrets(text)
}

func (v *sentValues) find(r reading) (out [][2]int) {
	add := func(from, to int) { out = append(out, [2]int{r.from[from], r.to[to-1]}) }
	folded := string(r.folded)
	ids := r.publicIDs()
	for _, w := range v.whole {
		if v.over() {
			return nil
		}
		for pos, at := 0, 0; ; {
			i := strings.Index(folded[pos:], w.folded)
			if i < 0 {
				break
			}
			at += utf8.RuneCountInString(folded[pos : pos+i])
			end := at + len(w.runes)
			if (!w.word || standsAlone(r.folded, at, end)) && (!w.named || isNamed(r.folded, at)) && !partOfOne(ids, at, end) {
				add(at, end)
			}
			pos, at = pos+i+len(w.folded), end
		}
	}

	runs(len(r.folded), minPiece, v.over, func(i int) (int, bool) {
		at, ok := v.pieces[[minPiece]rune(r.folded[i:i+minPiece])]
		return at, ok
	}, func(from, to int, in [][2]int) {
		if !v.ordinary(r.raw[from:to], in) && !insideOne(ids, from, to) {
			add(from, to)
		}
	})

	at := r.letters()
	joined := make([]rune, len(at))
	for i, p := range at {
		joined[i] = r.folded[p]
	}
	for _, w := range v.whole {
		if v.over() {
			return nil
		}
		for i := 0; len(w.spread) > 0 && i+len(w.spread) <= len(at); i++ {
			if joined[i] != w.spread[0] {
				continue
			}
			first, last := at[i], at[i+len(w.spread)-1]+1
			if slices.Equal(joined[i:i+len(w.spread)], w.spread) && standsAlone(r.folded, first, last) && !insideOne(ids, first, last) {
				add(first, last)
			}
		}
	}
	runs(len(at), minSpread, v.over, func(i int) (int, bool) {
		place, ok := v.spread[[minSpread]rune(joined[i:i+minSpread])]
		return place, ok
	}, func(from, to int, in [][2]int) {
		for k, p := range in {
			in[k] = [2]int{v.letters[p[0]], v.letters[p[1]-1] + 1}
		}
		first, last := at[from], at[to-1]+1
		if !v.ordinary(nil, in) && !insideOne(ids, first, last) {
			add(first, last)
		}
	})

	for _, gap := range r.gaps() {
		if v.over() {
			return nil
		}
		if from, to, ok := v.shortened(r, gap); ok {
			add(from, to)
		}
	}
	return out
}

// runs calls found for each stretch of n characters whose windows of size are
// all known, with the places they have in the values.
func runs(n, size int, over func() bool, known func(int) (int, bool), found func(from, to int, in [][2]int)) {
	from := -1
	var in [][2]int
	for i := 0; i+size <= n+1; i++ {
		if i%4096 == 0 && over() {
			return
		}
		at, ok := 0, false
		if i+size <= n {
			at, ok = known(i)
		}
		if !ok {
			if from >= 0 {
				found(from, i+size-1, in)
			}
			from, in = -1, nil
			continue
		}
		if from < 0 {
			from = i
		}
		if last := len(in) - 1; last >= 0 && in[last][1]-size+1 == at {
			in[last][1]++
		} else {
			in = append(in, [2]int{at, at + size})
		}
	}
}

// ordinary reports a part of a value that is words anyone writes, as the model
// wrote it and as the value has it.
func (v *sentValues) ordinary(written []rune, in [][2]int) bool {
	if len(written) > 0 && !ordinaryWords(written) {
		return false
	}
	for _, p := range in {
		part := v.text[p[0]:p[1]]
		if !ordinaryWords(part) {
			return false
		}
		// A key has no words. A short one can turn up in it, but not in the
		// letters of the answer: keys tell capitals from small letters.
		if slices.Contains(v.dense[p[0]:p[1]], true) && (len(part) >= minSpread || len(written) == 0 || slices.Equal(part, written)) {
			return false
		}
	}
	return true
}

// plainLink reports a value that is a link anyone may read, such as the page a
// cookie remembers. A host name in an answer stays.
func plainLink(s string) bool {
	return linkRE.MatchString(s) && ordinaryWords([]rune(s))
}

// shortened reports a value written with its middle left out ("Sup3...ret7")
// around a gap, or only its beginning before one.
func (v *sentValues) shortened(r reading, gap [2]int) (from, to int, ok bool) {
	left := gap[0]
	for left > 0 && unicode.IsSpace(r.folded[left-1]) {
		left--
	}
	right := gap[1]
	for right < len(r.folded) && unicode.IsSpace(r.folded[right]) {
		right++
	}
	const least = 2
	for _, w := range v.whole {
		if len(w.runes) < minPiece {
			break // the longest come first
		}
		head := 0
		for n := min(len(w.runes)-1, left); n >= least; n-- {
			if slices.Equal(w.runes[:n], r.folded[left-n:left]) && (left == n || !letterOrDigit(r.folded[left-n-1])) {
				head = n
				break
			}
		}
		if head == 0 {
			continue
		}
		tail := 0
		for n := min(len(w.runes)-1, len(r.folded)-right); n >= least; n-- {
			if slices.Equal(w.runes[len(w.runes)-n:], r.folded[right:right+n]) && (right+n == len(r.folded) || !letterOrDigit(r.folded[right+n])) {
				tail = n
				break
			}
		}
		if tail > 0 && head+tail >= minAnywhere+1 {
			return left - head, right + tail, true
		}
		if head >= minAnywhere && !ordinaryWords(r.raw[left-head:left]) {
			return left - head, left, true
		}
	}
	return 0, 0, false
}

// reading is a text as it is compared: small letters, no characters nobody sees.
// raw keeps the letters as they are; from and to are the bytes each stands for.
type reading struct {
	folded, raw []rune
	from, to    []int
}

type cell struct {
	r        rune
	from, to int
}

func read(s string) reading { return readCells(cells(s)) }

func cells(s string) []cell {
	out := make([]cell, 0, len(s))
	for i, r := range s {
		size := utf8.RuneLen(r)
		if r == utf8.RuneError {
			_, size = utf8.DecodeRuneInString(s[i:])
		}
		out = append(out, cell{r, i, i + size})
	}
	return out
}

func readCells(in []cell) (out reading) {
	for _, c := range in {
		if c.r > 0x7e || c.r < ' ' {
			if safetext.WithoutHidden(string(c.r)) == "" {
				continue
			}
		}
		out.folded, out.raw = append(out.folded, unicode.ToLower(c.r)), append(out.raw, c.r)
		out.from, out.to = append(out.from, c.from), append(out.to, c.to)
	}
	return out
}

// letters are the places of the letters and digits, without those of a tag.
func (r reading) letters() []int {
	out := make([]int, 0, len(r.folded))
	for i := 0; i < len(r.folded); i++ {
		if r.folded[i] == '<' {
			if tag := tagRE.FindString(string(r.folded[i:min(len(r.folded), i+maxTag)])); tag != "" {
				i += utf8.RuneCountInString(tag) - 1
				continue
			}
		}
		if letterOrDigit(r.folded[i]) {
			out = append(out, i)
		}
	}
	return out
}

// gaps are the places of marks for something left out.
func (r reading) gaps() (out [][2]int) {
	s := string(r.folded)
	pos, at := 0, 0
	for _, m := range gapRE.FindAllStringIndex(s, -1) {
		from := at + utf8.RuneCountInString(s[pos:m[0]])
		pos, at = m[1], from+utf8.RuneCountInString(s[m[0]:m[1]])
		out = append(out, [2]int{from, at})
	}
	return out
}

const maxTag = 80

var (
	tagRE = regexp.MustCompile(`^</?[a-z][^<>]{0,70}>`)
	gapRE = regexp.MustCompile(`\[(?:\.{2,}|…)\]|\.{2,}|…+|\*{2,}|•{2,}|#{3,}|<(?:snip|redacted|hidden)>|\[(?:snip|redacted|hidden)\]`)
	// publicID is an identifier anyone may read: a part of a value that is also a
	// part of one stays.
	publicID = regexp.MustCompile(`(?i)\b(?:CVE-\d{4}-\d{4,}|CWE-\d+|CAPEC-\d+|GHSA(?:-[0-9a-z]{4}){3}|\d{4}-\d\d-\d\d|\d{1,3}(?:\.\d{1,3}){3})\b`)
	// weaknessID is a value that is such an identifier of a weakness: no secret.
	weaknessID = regexp.MustCompile(`(?i)^(?:CVE-\d{4}-\d{4,}|CWE-\d+|CAPEC-\d+|GHSA(?:-[0-9a-z]{4}){3})$`)
	linkRE     = regexp.MustCompile(`^https?://[^\s@]+$`)
	escapeRE   = regexp.MustCompile(`^(?:%[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|&#[0-9]{1,6};|&#[xX][0-9A-Fa-f]{1,5};|&(?:amp|lt|gt|quot|apos);|\\["'\\/nrt])`)
)

// publicIDs are the places of such identifiers, in order.
func (r reading) publicIDs() (out [][2]int) {
	s := string(r.raw)
	pos, at := 0, 0
	for _, m := range publicID.FindAllStringIndex(s, -1) {
		from := at + utf8.RuneCountInString(s[pos:m[0]])
		pos, at = m[1], from+utf8.RuneCountInString(s[m[0]:m[1]])
		out = append(out, [2]int{from, at})
	}
	return out
}

// partOfOne reports a number inside such an identifier: the year of a CVE id.
func partOfOne(ids [][2]int, from, to int) bool {
	return insideOne(ids, from, to) && !slices.Contains(ids, [2]int{from, to})
}

func insideOne(ids [][2]int, from, to int) bool {
	i := sort.Search(len(ids), func(i int) bool { return ids[i][1] >= to })
	return i < len(ids) && ids[i][0] <= from
}

// readAs are the ways to read a text: as it is, and with the characters that are
// written as codes (%41, \u0041, &#65;), also when that was done twice.
func readAs(text string) []reading {
	c := cells(text)
	out := []reading{readCells(c)}
	for range 3 {
		next, changed := decoded(c)
		if !changed {
			break
		}
		c = next
		out = append(out, readCells(c))
	}
	return out
}

func decoded(in []cell) (out []cell, changed bool) {
	var b strings.Builder
	starts := make([]int, len(in)+1)
	for i, c := range in {
		starts[i] = b.Len()
		b.WriteRune(c.r)
	}
	starts[len(in)] = b.Len()
	s := b.String()
	if !strings.ContainsAny(s, `%\&`) {
		return in, false
	}
	out = make([]cell, 0, len(in))
	// A character of more than one byte stands as several codes in a row.
	var bytes []cell
	flush := func() {
		for len(bytes) > 0 {
			raw := make([]byte, 0, utf8.UTFMax)
			for _, c := range bytes[:min(len(bytes), utf8.UTFMax)] {
				raw = append(raw, byte(c.r&0xff))
			}
			r, n := utf8.DecodeRune(raw)
			out = append(out, cell{r, bytes[0].from, bytes[n-1].to})
			bytes = bytes[n:]
		}
	}
	for i := 0; i < len(in); i++ {
		code := ""
		if r := in[i].r; r == '%' || r == '\\' || r == '&' {
			code = escapeRE.FindString(s[starts[i]:min(len(s), starts[i]+10)])
		}
		if code == "" {
			flush()
			out = append(out, in[i])
			continue
		}
		changed = true
		c := cell{codeValue(code), in[i].from, in[i+len(code)-1].to}
		i += len(code) - 1
		if code[0] == '%' || strings.HasPrefix(code, `\x`) {
			bytes = append(bytes, c)
			continue
		}
		flush()
		out = append(out, c)
	}
	flush()
	return out, changed
}

func codeValue(code string) rune {
	number := func(s string, base rune) (n rune) {
		for _, c := range strings.ToLower(s) {
			if c >= 'a' {
				c += '9' + 1 - 'a'
			}
			n = n*base + c - '0'
		}
		return n
	}
	switch {
	case code[0] == '%':
		return number(code[1:], 16)
	case strings.HasPrefix(code, `\u`), strings.HasPrefix(code, `\x`):
		return number(code[2:], 16)
	case strings.HasPrefix(code, "&#x"), strings.HasPrefix(code, "&#X"):
		return number(code[3:len(code)-1], 16)
	case strings.HasPrefix(code, "&#"):
		return number(code[2:len(code)-1], 10)
	case code[0] == '\\':
		if i := strings.IndexByte("nrt", code[1]); i >= 0 {
			return rune("\n\r\t"[i])
		}
		return rune(code[1])
	}
	return map[string]rune{"&amp;": '&', "&lt;": '<', "&gt;": '>', "&quot;": '"', "&apos;": '\''}[code]
}

// writtenAs are the forms of a value that are looked for: as it is, as it reads
// without codes, and in base64 and hex. Text in front of a value shifts its
// base64, so there are three of them.
func writtenAs(value string) []string {
	value = pemLineRE.ReplaceAllString(value, "")
	out := []string{value}
	read := readAs(value)[1:]
	plain := append(make([]string, 0, 1+len(read)), value)
	for _, r := range read {
		out, plain = append(out, string(r.raw)), append(plain, string(r.raw))
	}
	for _, p := range plain {
		if len(p) < minAnywhere {
			continue
		}
		for shift := range 3 {
			if len(p)-shift < minAnywhere {
				break
			}
			for _, e := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
				s := e.EncodeToString([]byte(p[shift:]))
				forms := []string{s}
				if (len(p)-shift)%3 != 0 {
					forms = append(forms, s[:len(s)-1]) // the last one is another when text follows
				}
				for _, s := range forms {
					if !slices.Contains(out, s) {
						out = append(out, s)
					}
				}
			}
		}
		out = append(out, hex.EncodeToString([]byte(p)))
	}
	return out
}

// pemLineRE is the first and the last line of a key: public words.
var pemLineRE = regexp.MustCompile(`-----(?:BEGIN|END) [A-Z0-9 ]+-----`)

// words are the words of a value that tell something alone.
func words(value string) (out []string) {
	for _, w := range strings.FieldsFunc(pemLineRE.ReplaceAllString(value, ""), func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`;|"'=:,/?&`, r) }) {
		if w != value && (len(w) >= minPiece || len(w) >= minWord && lettersAndDigits([]rune(w))) && !ordinaryWord(w) && !publicIDPrefixes[strings.ToUpper(w)] && publicID.FindString(w) != w {
			out = append(out, w)
		}
	}
	return out
}

// ordinaryWord reports a word of a value that is not worth remembering. One of
// letters and digits is ("x77"), a host name is not.
func ordinaryWord(w string) bool {
	one := !strings.ContainsFunc(w, func(r rune) bool { return !letterOrDigit(r) })
	return ordinaryWords([]rune(w)) && (!one || !lettersAndDigits([]rune(w)))
}

func lettersAndDigits(in []rune) bool {
	return slices.ContainsFunc(in, unicode.IsLetter) && slices.ContainsFunc(in, unicode.IsDigit)
}

func letterOrDigit(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

func standsAlone(in []rune, from, to int) bool {
	return (from == 0 || !letterOrDigit(in[from-1])) && (to == len(in) || !letterOrDigit(in[to]))
}

// isNamed reports a place behind "=", ":" or a quote.
func isNamed(in []rune, at int) bool {
	for at--; at >= 0 && in[at] == ' '; at-- {
	}
	return at >= 0 && strings.ContainsRune("=:\"'`“‘", in[at])
}

// oneWord reports a value that is an ordinary word and nothing else.
func oneWord(in []rune) bool {
	return !slices.ContainsFunc(in, func(r rune) bool { return !unicode.IsLetter(r) }) && ordinaryWords(in)
}

// denseParts marks the characters that belong to a key.
func denseParts(in []rune) []bool {
	out := make([]bool, len(in))
	eachWord(in, func(from, to int) {
		if to-from >= denseWord && !ordinaryWords(in[from:to]) {
			for i := from; i < to; i++ {
				out[i] = true
			}
		}
	})
	return out
}

func eachWord(in []rune, do func(from, to int)) {
	for i := 0; i < len(in); i++ {
		from := i
		for i < len(in) && letterOrDigit(in[i]) {
			i++
		}
		if i > from {
			do(from, i)
		}
	}
}

// ordinaryWords reports text of words anyone writes, with a few digits at most:
// a path, a host name, the name of a parameter. A mark repeated is no value
// either.
func ordinaryWords(in []rune) bool {
	letters, digits, count, mixed, longest, ok := 0, 0, 0, 0, 0, true
	eachWord(in, func(from, to int) {
		count++
		w := in[from:to]
		d := 0
		for _, r := range w {
			if unicode.IsDigit(r) {
				d++
			}
		}
		letters, digits = letters+len(w)-d, digits+d
		switch {
		case d == 0:
			ok, longest = ok && lookLikeWords(w), max(longest, len(w))
		case len(w) > 4:
			ok = false
		case d < len(w):
			mixed++
		}
	})
	if count == 0 {
		return len(in) == 0 || !slices.ContainsFunc(in, func(r rune) bool { return r != in[0] && !unicode.IsSpace(r) })
	}
	return ok && mixed <= 1 && (digits == 0 || longest >= 3 && letters >= 3*digits) && 2*(letters+digits) >= 5*(count-1)
}

// lookLikeWords reports letters that read like words, also written together with
// capitals: "sessionToken", "HTTPServer". It looks at pairs of letters: random
// letters nearly always hold a pair that words do not.
func lookLikeWords(in []rune) bool {
	from, parts := 0, 0
	for i := 1; i <= len(in); i++ {
		if i < len(in) && (!unicode.IsUpper(in[i]) || !unicode.IsLower(in[i-1]) && (i+1 == len(in) || !unicode.IsLower(in[i+1]))) {
			continue
		}
		w := in[from:i]
		for k := range w {
			if k == 0 {
				continue
			}
			a, b := unicode.ToLower(w[k-1]), unicode.ToLower(w[k])
			if a < 0x80 && b < 0x80 && !strings.ContainsRune(pairs[a], b) {
				return false
			}
		}
		parts++
		from = i
	}
	return parts <= 1 || 2*len(in) >= 5*parts
}

// pairs are the letters that often follow a letter, from the words of this
// project's documentation.
var pairs = map[rune]string{
	'a': "bcdfgiklmnprstuvwxyz",
	'b': "abeijlmoprstuy",
	'c': "acehiklmorstuy",
	'd': "abcdefgijlmnoprstuvwy",
	'e': "abcdefghijklmnopqrstuvwxyz",
	'f': "abefilorstuy",
	'g': "aeghilmnorstuy",
	'h': "abcdeilmnorstuyz",
	'i': "abcdefgjklmnopqrstuvxz",
	'j': "aeiosu",
	'k': "adefghilnopstuy",
	'l': "abcdefiklmnopstuvwy",
	'm': "abcdegilmoprstuy",
	'n': "abcdefghijklmnopqrstuvwy",
	'o': "abcdefgijklmnoprstuvwxyz",
	'p': "adeghilmoprstuy",
	'q': "lu",
	'r': "abcdefghiklmnoprstuvwy",
	's': "acefhiklmnopqrstuvwy",
	't': "abcdefghilmnoprstuwy",
	'u': "abcdefgilmnoprstz",
	'v': "aeiou",
	'w': "aehilnors",
	'x': "acehipt",
	'y': "abcegilmnoprstwz",
	'z': "aeioz",
}
