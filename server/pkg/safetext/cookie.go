package safetext

import (
	"regexp"
	"strings"
)

// kindCookie names the value of one cookie.
const kindCookie = "cookie"

// maxCookieName bounds the search for the "=" of a pair.
const maxCookieName = 128

// longCookieName is the length from which a name without a value may be the
// secret itself: a padded base64 text ends in "=".
const longCookieName = 16

// cookieHeadRE finds the name of a Cookie or Set-Cookie header, anywhere in a
// line, also as a quoted JSON member ("Cookie": ...) and after a line break
// written as \r\n.
var cookieHeadRE = regexp.MustCompile(`(?i)(?:\b|\\[rnt])((?:set-)?cookie)(\\?["'])?[ \t]*:[ \t]*`)

// cookieAttributes are the attributes of a Set-Cookie header with the only
// values that stay readable. Anything else after such a name is a value.
var cookieAttributes = map[string]*regexp.Regexp{
	"path":     regexp.MustCompile(`^/[^\s;,"'\\]*`),
	"domain":   regexp.MustCompile(`^(?i:localhost|\.?[a-z0-9-]+(?:\.[a-z0-9-]+)+)`),
	"max-age":  regexp.MustCompile(`^-?[0-9]{1,12}`),
	"samesite": regexp.MustCompile(`^(?i:strict|lax|none)`),
	"priority": regexp.MustCompile(`^(?i:low|medium|high)`),
	"expires":  regexp.MustCompile(`^(?i:[a-z]{3,9},? [0-9]{1,2}[ -][a-z]{3}[ -][0-9]{2,4} [0-9:]{8}(?: gmt| utc)?|-1|0)`),
}

// cookieReader reads the cookies of one header value, text[pos:end].
//
// exact: the header value is known to reach to end (a header line, a quoted
// header), so what is no cookie name or attribute is a value. Otherwise the
// header stands in a sentence that may go on behind it.
type cookieReader struct {
	text  string
	end   int
	exact bool
	list  bool // printed as [a=b c=d]: the last value ends in "]"

	part  int // end of the part being read: the next ";" or end
	pairs bool
	found []SecretSpan
}

// CookieHeader is the value of a Cookie or Set-Cookie header, text[Start:End],
// when its end is certain: the header is a line of its own or stands in quotes.
type CookieHeader struct {
	Start, End int
	Set        bool // Set-Cookie
}

// CookieHeaders returns the cookie headers of text whose end is certain, for a
// caller that also looks at the names and attributes FindSecrets leaves. The
// positions are those of text, as in FindSecrets.
func CookieHeaders(text string) []CookieHeader {
	heads := func(text string) [][]int { return cookieHeadRE.FindAllStringSubmatchIndex(text, -1) }
	_, out := readCookieHeaders(text, heads(text))
	if strings.ContainsFunc(text, isHidden) {
		seen, back := withoutHidden(text)
		_, more := readCookieHeaders(seen, heads(seen))
		for _, h := range more {
			out = append(out, CookieHeader{Start: back.position(h.Start), End: back.position(h.End-1) + 1, Set: h.Set})
		}
	}
	return out
}

// readCookieHeaders reads the headers at heads, the matches of cookieHeadRE. It
// returns one span for each cookie value: the name of the header, the names of
// the cookies and the attributes stay. The value of a header at the start of a
// line, or of a quoted JSON member, is one span when it has no name=value pair.
func readCookieHeaders(text string, heads [][]int) ([]SecretSpan, []CookieHeader) {
	var out []SecretSpan
	var headers []CookieHeader
	done := 0
	for i, h := range heads {
		if h[2] < done { // part of a header value that was read already
			continue
		}
		limit := len(text)
		if i+1 < len(heads) {
			limit = heads[i+1][2]
		}
		var spans []SecretSpan
		var values [][2]int
		spans, values, done = findCookieHeader(text, h, limit)
		out = append(out, spans...)
		for _, v := range values {
			if v[0] < v[1] {
				headers = append(headers, CookieHeader{Start: v[0], End: v[1], Set: len("cookie") < h[3]-h[2]})
			}
		}
	}
	return out, headers
}

// findCookieHeader reads the header h found by cookieHeadRE; next is the start
// of the following one. It returns the header values with a certain end too, and
// the end of what it read.
func findCookieHeader(text string, h []int, next int) ([]SecretSpan, [][2]int, int) {
	name, start := h[2], h[1]
	if atLineStart(text, name) {
		end := lineEnd(text, start, len(text))
		from, to := cookieLine(text, start, end)
		return wholeUnlessPairs(text, from, to), [][2]int{{from, to}}, end
	}
	if h[4] >= 0 {
		if values, end := cookieMember(text, start); len(values) > 0 {
			var spans []SecretSpan
			for _, v := range values {
				spans = append(spans, wholeUnlessPairs(text, v[0], v[1])...)
			}
			return spans, values, end
		}
	}
	if q, ok := quoteBefore(text, name); ok && h[4] < 0 {
		if end := closingQuote(text, start, lineEnd(text, start, min(len(text), start+maxQuoted)), q); end >= 0 {
			return readCookies(text, start, end, true, false), [][2]int{{start, end}}, end
		}
	}
	end := lineEnd(text, start, next)
	for _, br := range []string{`\r`, `\n`} {
		if i := strings.Index(text[start:end], br); i >= 0 {
			end = start + i
		}
	}
	list := start < end && text[start] == '['
	if list {
		start++
	}
	return readCookies(text, start, end, false, list), nil, end
}

// cookieLine returns the value of a header that is a line of its own.
func cookieLine(text string, start, end int) (int, int) {
	end = start + len(strings.TrimRight(text[start:end], " \t"))
	if start < end && (text[start] == '"' || text[start] == '\'') {
		if end-1 > start && text[end-1] == text[start] {
			end--
		}
		start++
	}
	return start, end
}

// cookieMember returns the values of a quoted JSON member, a string or a list
// of strings, and the end of what it read.
func cookieMember(text string, pos int) ([][2]int, int) {
	list := pos < len(text) && text[pos] == '['
	if list {
		pos = skipAny(text, pos+1, len(text), " \t\r\n")
	}
	var out [][2]int
	for {
		q, size := quoteAt(text, pos)
		if size == 0 {
			return out, pos
		}
		pos += size
		line := lineEnd(text, pos, len(text))
		end := closingQuote(text, pos, line, q)
		if end < 0 {
			return append(out, [2]int{pos, line}), line
		}
		out = append(out, [2]int{pos, end})
		pos = end + size
		if !list {
			return out, pos
		}
		after := skipAny(text, pos, len(text), " \t\r\n")
		if after >= len(text) || text[after] != ',' {
			return out, pos
		}
		pos = skipAny(text, after+1, len(text), " \t\r\n")
	}
}

func wholeUnlessPairs(text string, start, end int) []SecretSpan {
	r := cookieReader{text: text, end: end, exact: true}
	r.read(start)
	if r.pairs {
		return r.found
	}
	if strings.TrimSpace(text[start:end]) == "" {
		return nil
	}
	return []SecretSpan{{Start: start, End: end, Kind: kindCookie}}
}

func readCookies(text string, start, end int, exact, list bool) []SecretSpan {
	r := cookieReader{text: text, end: end, exact: exact, list: list}
	r.read(start)
	if !r.pairs {
		return nil
	}
	return r.found
}

func (r *cookieReader) read(pos int) {
	r.part = pos
	first := true // the first part, or one behind a ";"
	for pos < r.end {
		if pos >= r.part {
			r.part = r.partEnd(pos)
		}
		if strings.IndexByte(" \t;,", r.text[pos]) >= 0 {
			first = first || r.text[pos] == ';'
			pos++
			continue
		}
		name, value, ok := cookieName(r.text[pos:r.end], r.exact)
		if !ok {
			r.nameless(pos, first)
			pos, first = r.part, false
			continue
		}
		next := r.attribute(r.text[pos:pos+name], pos+value)
		if next < 0 {
			next = r.value(pos, pos+name, pos+value)
		}
		pos, first = next, false
	}
}

func (r *cookieReader) partEnd(pos int) int {
	if r.text[pos] == ';' {
		return pos + 1
	}
	if i := strings.IndexByte(r.text[pos:r.end], ';'); i >= 0 {
		return pos + i
	}
	return r.end
}

// nameless reads a part without a name: an attribute such as Secure, words of
// the sentence, or a value.
func (r *cookieReader) nameless(pos int, first bool) {
	part := strings.TrimRight(r.text[pos:r.part], " \t")
	if isCookieFlag(part) || !strings.ContainsFunc(part, isWordRune) {
		return
	}
	if !r.exact && (!first || !r.pairs || strings.ContainsAny(part, " \t")) {
		return
	}
	r.add(pos, pos+len(part))
}

// attribute returns the end of an attribute with a value that stays, or -1.
func (r *cookieReader) attribute(name string, value int) int {
	re := cookieAttributes[strings.ToLower(name)]
	if re == nil {
		return -1
	}
	n := len(re.FindString(r.text[value:r.end]))
	if n == 0 {
		return -1
	}
	if after := value + n; after < r.end && strings.IndexByte(" \t;,.\"'`)]\\", r.text[after]) < 0 {
		return -1
	}
	return value + n
}

// value adds the value of the cookie named text[name:nameEnd] and returns its
// end.
func (r *cookieReader) value(name, nameEnd, start int) int {
	r.pairs = true
	if start < r.end && (r.text[start] == '"' || r.text[start] == '\'') {
		if end := closingQuote(r.text, start+1, min(r.end, start+maxQuoted), r.text[start]); end >= 0 {
			r.add(start+1, end)
			return end + 1
		}
		start++
	}
	end := r.valueEnd(start)
	next := end
	if !r.exact {
		end = start + len(strings.TrimRight(r.text[start:end], ".,)"))
		if r.list && next == r.end && end > start && r.text[end-1] == ']' {
			end--
		}
	}
	if strings.Trim(r.text[start:end], "= \t") != "" {
		r.add(start, end)
	} else if nameEnd-name >= longCookieName {
		r.add(name, end)
	}
	return max(next, start)
}

func (r *cookieReader) valueEnd(start int) int {
	part := max(r.part, start)
	if r.exact {
		// Headers folded into one line: "a=1, b=2".
		for i := start; i < part; i++ {
			if r.text[i] != ',' {
				continue
			}
			next := skipAny(r.text, i+1, part, " \t")
			if _, _, ok := cookieName(r.text[next:part], false); ok {
				return i
			}
			i = next - 1
		}
		return start + len(strings.TrimRight(r.text[start:part], " \t"))
	}
	run := strings.IndexAny(r.text[start:part], " \t\"'`")
	if run < 0 {
		return part
	}
	end := start + run
	// A value with spaces, when another cookie or attribute follows it.
	if part < r.end && strings.IndexByte(" \t", r.text[end]) >= 0 && r.cookieAt(part+1) {
		return start + len(strings.TrimRight(r.text[start:part], " \t"))
	}
	return end
}

// cookieAt reports a cookie or an attribute at pos.
func (r *cookieReader) cookieAt(pos int) bool {
	pos = skipAny(r.text, pos, r.end, " \t")
	if _, _, ok := cookieName(r.text[pos:r.end], false); ok {
		return true
	}
	word := r.text[pos:min(pos+maxCookieName, r.end)]
	if i := strings.IndexByte(word, ';'); i >= 0 {
		word = word[:i]
	}
	return isCookieFlag(strings.TrimSpace(word))
}

func (r *cookieReader) add(start, end int) {
	if end > start {
		r.found = append(r.found, SecretSpan{Start: start, End: end, Kind: kindCookie})
	}
}

// cookieName reads "name=" at the start of s and returns the end of the name
// and the start of the value. spaces allows them around the "=".
func cookieName(s string, spaces bool) (name, value int, ok bool) {
	end := strings.IndexAny(s[:min(len(s), maxCookieName)], " \t\r\n;,=\"'`\\")
	if end <= 0 {
		return 0, 0, false
	}
	eq := end
	if spaces {
		eq = skipAny(s, end, len(s), " \t")
	}
	if eq >= len(s) || s[eq] != '=' {
		return 0, 0, false
	}
	value = eq + 1
	if spaces {
		value = skipAny(s, value, len(s), " \t")
	}
	return end, value, true
}

func isCookieFlag(s string) bool {
	switch strings.ToLower(strings.TrimRight(s, ".,)] \t")) {
	case "secure", "httponly", "partitioned":
		return true
	}
	return false
}

func isWordRune(r rune) bool {
	return r > 0x7f || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
}

// atLineStart reports whether only blanks, or the "> " and "< " a verbose HTTP
// client prints, stand before pos in its line.
func atLineStart(text string, pos int) bool {
	before := strings.TrimRight(text[:pos], " \t")
	if n := len(before); n > 0 && (before[n-1] == '<' || before[n-1] == '>') {
		before = strings.TrimRight(before[:n-1], " \t")
	}
	return before == "" || before[len(before)-1] == '\n' || before[len(before)-1] == '\r'
}

// lineEnd returns the end of the line of pos, at most limit.
func lineEnd(text string, pos, limit int) int {
	limit = max(pos, limit)
	if i := strings.IndexAny(text[pos:limit], "\r\n"); i >= 0 {
		return pos + i
	}
	return limit
}

func skipAny(text string, pos, end int, chars string) int {
	for pos < end && strings.IndexByte(chars, text[pos]) >= 0 {
		pos++
	}
	return pos
}

// escapedQuote stands for \", the quote of a JSON text inside another one.
const escapedQuote = '\\'

// quoteAt returns the quote at pos and its length in bytes, 0 for none.
func quoteAt(text string, pos int) (byte, int) {
	switch {
	case strings.HasPrefix(text[pos:], `\"`):
		return escapedQuote, 2
	case pos < len(text) && (text[pos] == '"' || text[pos] == '\''):
		return text[pos], 1
	}
	return 0, 0
}

// quoteBefore returns the quote that ends at pos.
func quoteBefore(text string, pos int) (byte, bool) {
	switch {
	case strings.HasSuffix(text[:pos], `\"`):
		return escapedQuote, true
	case pos > 0 && (text[pos-1] == '"' || text[pos-1] == '\''):
		return text[pos-1], true
	}
	return 0, false
}

// closingQuote returns the position of the quote that closes q in
// text[pos:end], or -1.
func closingQuote(text string, pos, end int, q byte) int {
	if q == escapedQuote {
		if i := strings.Index(text[pos:end], `\"`); i >= 0 {
			return pos + i
		}
		return -1
	}
	for ; pos < end; pos++ {
		switch text[pos] {
		case '\\':
			pos++
		case q:
			return pos
		}
	}
	return -1
}
