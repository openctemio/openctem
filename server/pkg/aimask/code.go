package aimask

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Lines of code hold dotted names that are no hosts: "req.query.name" ends like
// a public domain. Such a name stays readable when it stands where the language
// has an identifier, outside strings and comments, and the caller has looked up
// that it is none of the organization's own names (CheckedNames). Whatever is
// not certain is masked like any other text.

// language is what is needed to tell strings and comments from code.
type language struct {
	line   string   // starts a comment to the end of the line
	block  bool     // /* */
	triple []string // strings over several lines
	quotes string   // strings on one line
	raw    byte     // a string over several lines, one character
	rawEsc bool     // a backslash escapes in it
	life   bool     // 'a is a name, not the start of a string
	slash  bool     // /a/ is a pattern, which may hold a quote
	unsure *regexp.Regexp
}

const tripleQuote = `"""`

var languages = func() map[string]language {
	js := language{line: "//", block: true, quotes: `"'`, raw: '`', rawEsc: true, slash: true,
		// Markup between the code: its text is no code.
		unsure: regexp.MustCompile(`</|/>|<>|(?m:(?:^|[\s(>{])<[A-Za-z][\w.-]*(?:\s[^<>]*)?>)`)}
	jvm := language{line: "//", block: true, triple: []string{tripleQuote}, quotes: `"'`}
	c := language{line: "//", block: true, quotes: `"'`, unsure: regexp.MustCompile(`R"|(?m:^\s*#\s*(?:error|warning))`)}
	out := map[string]language{
		"py":    {line: "#", triple: []string{tripleQuote, `'''`}, quotes: `"'`},
		"go":    {line: "//", block: true, quotes: `"'`, raw: '`'},
		"cs":    {line: "//", block: true, quotes: `"'`, unsure: regexp.MustCompile(`@\$?"|"""`)},
		"rs":    {line: "//", block: true, quotes: `"'`, life: true, unsure: regexp.MustCompile(`r#*"|/\*[^*/]*/\*`)},
		"swift": {line: "//", block: true, triple: []string{tripleQuote}, quotes: `"`, slash: true, unsure: regexp.MustCompile(`#"`)},
		"dart":  {line: "//", block: true, triple: []string{tripleQuote, `'''`}, quotes: `"'`, unsure: regexp.MustCompile(`\br["']`)},
		"rb": {line: "#", quotes: `"'`, raw: '`', rawEsc: true, slash: true,
			unsure: regexp.MustCompile(`%[qQwWiIrxs]?[^\w\s=]|<<[~-]?["'A-Za-z]|(?m:^=begin|^=end|^__END__)|\?["']`)},
	}
	for _, e := range []string{"js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts"} {
		out[e] = js
	}
	for _, e := range []string{"java", "kt", "kts", "scala"} {
		out[e] = jvm
	}
	for _, e := range []string{"c", "h", "cc", "cpp", "cxx", "hpp", "hh"} {
		out[e] = c
	}
	return out
}()

// codeWords may stand next to a name in code. Other words next to it read like a
// sentence: an excerpt can begin inside a comment.
var codeWords = func() map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(`and as assert async await break by case catch class const continue def default defer
		del delete do elif else elsif end except export extends final finally for from func function go goto if implements
		import in instanceof interface internal is lambda let match mut namespace new not or override package private
		protected pub public raise return select static struct super switch then throw throws try type typeof unless until
		use using val var void when where while with yield`) {
		out[w] = true
	}
	return out
}()

var (
	sentenceRE = regexp.MustCompile(`[A-Za-z]+(?:[ \t]+[A-Za-z]+){2,}`)
	starLineRE = regexp.MustCompile(`(?m)^[ \t]*\*(?:[ \t]|$)`)
)

// codeAt says for every byte whether it is code: not in a string and not in a
// comment. nil: the language is not known or the quoting cannot be told.
func codeAt(text, file string) []bool {
	lang, ok := languages[strings.TrimPrefix(strings.ToLower(path.Ext(strings.ReplaceAll(file, `\`, "/"))), ".")]
	if !ok || lang.unsure != nil && lang.unsure.MatchString(text) {
		return nil
	}
	out := make([]bool, len(text))
	for i := 0; i < len(text); {
		rest := text[i:]
		if strings.HasPrefix(rest, lang.line) {
			if n := strings.IndexByte(rest, '\n'); n >= 0 {
				i += n
				continue
			}
			break
		}
		if lang.block {
			if strings.HasPrefix(rest, "*/") {
				return nil // the text began inside a comment
			}
			if strings.HasPrefix(rest, "/*") {
				n := strings.Index(rest[2:], "*/")
				if n < 0 {
					return nil
				}
				i += n + 4
				continue
			}
		}
		n := lang.stringAt(text, i)
		if n < 0 || n == 0 && text[i] == '/' && lang.slash && patternMayStart(text[:i]) {
			return nil
		}
		if n > 0 {
			i += n
			continue
		}
		out[i] = true
		i++
	}
	return withoutSentences(text, out, lang)
}

// stringAt is the length of the string that begins at i: 0 for none, -1 when its
// end cannot be told.
func (lang language) stringAt(text string, i int) int {
	rest, c := text[i:], text[i]
	if j := slices.IndexFunc(lang.triple, func(t string) bool { return strings.HasPrefix(rest, t) }); j >= 0 {
		n := closing(rest[3:], lang.triple[j], true, true)
		if n < 0 || strings.Contains(rest[3:3+n], "\n") && !opens(text[:i]) {
			return -1
		}
		return n + 6
	}
	switch {
	case lang.raw != 0 && c == lang.raw:
		n := closing(rest[1:], string(c), lang.rawEsc, true)
		if n < 0 || strings.Contains(rest[1:1+n], "\n") && !opens(text[:i]) {
			return -1
		}
		return n + 2
	case strings.IndexByte(lang.quotes, c) >= 0:
		n := closing(rest[1:], string(c), true, false)
		if c == '\'' && lang.life && (n < 0 || n > 1 && rest[1] != '\\') {
			return 0 // a lifetime
		}
		if n < 0 {
			return -1
		}
		return n + 2
	}
	return 0
}

// withoutSentences takes out lines that read like a sentence. nil: the text
// began inside a comment.
func withoutSentences(text string, out []bool, lang language) []bool {
	plain := []byte(text)
	for i, code := range out {
		if !code && plain[i] != '\n' {
			plain[i] = ';' // neither a word nor a space
		}
	}
	if lang.block && starLineRE.Match(plain) {
		return nil
	}
	for _, m := range sentenceRE.FindAllIndex(plain, -1) {
		words := 0
		for _, w := range strings.Fields(string(plain[m[0]:m[1]])) {
			if words++; codeWords[strings.ToLower(w)] {
				words = 0
			}
			if words == 3 {
				clearLine(out, text, m[0])
				break
			}
		}
	}
	return out
}

// closing is where the string ends that begins before s, or -1.
func closing(s, end string, escapes, lines bool) int {
	for i := 0; i < len(s); i++ {
		switch {
		case escapes && s[i] == '\\':
			i++
		case strings.HasPrefix(s[i:], end):
			return i
		case !lines && s[i] == '\n':
			return -1
		}
	}
	return -1
}

// opens: a string over several lines can begin after this text. Its end looks
// the same as its beginning, and an excerpt may start inside one.
func opens(before string) bool {
	t := strings.TrimRight(before, " \t")
	if n := len(t); n > 0 && strings.IndexByte("fFrRbBuU", t[n-1]) >= 0 && (n == 1 || !isWordByte(t[n-2])) {
		t = strings.TrimRight(t[:n-1], " \t")
	}
	if strings.HasSuffix(t, "\n") { // a description under the head of a function
		t = strings.TrimRight(t, " \t\r\n")
		return strings.HasSuffix(t, ":")
	}
	if t == "" {
		return false
	}
	return strings.IndexByte("=([{,+?&|>", t[len(t)-1]) >= 0 || strings.HasSuffix(t, "return")
}

// patternMayStart: a "/" after this text can begin a pattern, not a division.
func patternMayStart(before string) bool {
	t := strings.TrimRight(before, " \t\r\n")
	return t == "" || strings.IndexByte("(,=:[!&|?{};+-*%~^<>", t[len(t)-1]) >= 0 || endsInCodeWord(t)
}

func endsInCodeWord(t string) bool {
	from := len(t)
	for from > 0 && isWordByte(t[from-1]) {
		from--
	}
	return codeWords[t[from:]]
}

func isWordByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func clearLine(code []bool, text string, at int) {
	from := strings.LastIndexByte(text[:at], '\n') + 1
	to := len(text)
	if n := strings.IndexByte(text[at:], '\n'); n >= 0 {
		to = at + n
	}
	clear(code[from:to])
}

// identifierAt reports that text[a:b] stands where code has an identifier.
func identifierAt(text string, code []bool, a, b int) bool {
	if code == nil || slices.Contains(code[a:b], false) {
		return false
	}
	before := strings.TrimRight(text[:a], " \t")
	if len(before) < a && before != "" && isWordByte(before[len(before)-1]) && !endsInCodeWord(before) {
		return false
	}
	after := strings.TrimLeft(text[b:], " \t")
	if len(after) == len(text)-b || after == "" || !isWordByte(after[0]) {
		return true
	}
	n := 0
	for n < len(after) && isWordByte(after[n]) {
		n++
	}
	return codeWords[after[:n]]
}

// maxCheckedNames bounds one lookup; what is over it is masked.
const maxCheckedNames = 2000

// namesIn are the names a dotted identifier can hold: every run of its parts, as
// it is and reversed ("com.example.app" holds "example.com").
func namesIn(identifier string) []string {
	parts := strings.Split(identifier, ".")
	var out []string
	for i := range parts {
		for j := i + 1; j <= len(parts); j++ {
			run := slices.Clone(parts[i:j])
			out = append(out, strings.Join(run, "."))
			if len(run) > 1 {
				slices.Reverse(run)
				out = append(out, strings.Join(run, "."))
			}
		}
	}
	return out
}

// CodeNames are the names in these lines of code that decide whether an
// identifier may stay. The caller looks up which of them belong to the
// organization and hands both to CheckedNames.
func CodeNames(text, file string) []string {
	code := codeAt(text, file)
	seen := map[string]bool{}
	var out []string
	for _, ix := range hostRE.FindAllStringIndex(text, -1) {
		if !identifierAt(text, code, ix[0], ix[1]) || strings.Count(text[ix[0]:ix[1]], ".") > 15 {
			continue
		}
		// Names of hosts are stored in small letters, others as they were given.
		name := text[ix[0]:ix[1]]
		for _, n := range append(namesIn(strings.ToLower(name)), namesIn(name)...) {
			if !seen[n] && len(out) < maxCheckedNames {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

// CheckedNames tells the masker which names were looked up and which of them
// are the organization's own. An identifier with a name that was not looked up
// is masked.
func (m *Masker) CheckedNames(checked, own []string) {
	m.checked = make(map[string]bool, len(checked))
	for _, n := range checked {
		m.checked[strings.ToLower(n)] = false
	}
	for _, n := range own {
		m.checked[strings.ToLower(n)] = true
	}
}

// MaskCode is MaskStrict for lines of code of the named file: an identifier that
// only looks like a host stays.
func (m *Masker) MaskCode(text, file string) string {
	if !m.policy.Real && len(m.checked) > 0 {
		m.code = codeAt(text, file)
		defer func() { m.code = nil }()
	}
	return m.MaskStrict(text)
}

// identifier reports that text[a:b] is code and none of the organization's names.
func (m *Masker) identifier(text string, a, b int) bool {
	if m.code == nil || !identifierAt(text, m.code, a, b) {
		return false
	}
	return !slices.ContainsFunc(namesIn(strings.ToLower(text[a:b])), func(n string) bool {
		own, checked := m.checked[n]
		return own || !checked
	})
}
