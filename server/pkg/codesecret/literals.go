//nolint:goconst // tables of words
package codesecret

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// This file reads code as a row of names, signs and quoted literals, whatever
// the language, and finds the literals that are the value of a credential: one
// assigned to its name, compared with it, given to a call that takes it, or left
// over when a lookup finds nothing. A literal counts only next to such a name or
// call; role == "admin" and setName("x") stay.

// Span is the place of a value in a text.
type Span struct{ Start, End int }

// maxNested is how deep a literal is read for code of its own (JSON in a
// string, SQL in a call).
const maxNested = 3

// Values returns where text holds values that Mask hides because of the name,
// the call or the form around them. They are in order and do not overlap.
func Values(text string) []Span {
	lower := lowered(text)
	if !worthReading(lower) {
		return nil
	}
	s := &scanner{text: text}
	s.read(0, len(text), 0)
	s.patterns(lower)
	return s.result()
}

// worthReading is a cheap first look at lower-case text.
func worthReading(lower string) bool {
	if hintedShown(lower) {
		return true
	}
	for _, w := range callHints {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

func maskLiterals(code string, kind fileKind) string {
	spans := Values(code)
	if len(spans) == 0 {
		return code
	}
	var b strings.Builder
	b.Grow(len(code))
	last := 0
	for _, s := range spans {
		v := code[s.Start:s.End]
		if kind == kindText && !looksRandom(v) {
			continue // what a page says about a password
		}
		b.WriteString(code[last:s.Start])
		b.WriteString(hideLines(v))
		last = s.End
	}
	return b.String() + code[last:]
}

// hideLines hides a value and keeps its line breaks.
func hideLines(v string) string {
	if !strings.Contains(v, "\n") {
		return Hidden
	}
	lines := strings.Split(v, "\n")
	for i, raw := range lines {
		line, cr := strings.CutSuffix(raw, "\r")
		if t := strings.TrimSpace(line); t != "" && t != `\` {
			lines[i] = withCR(line[:len(line)-len(strings.TrimLeft(line, " \t"))]+Hidden, cr)
		}
	}
	return strings.Join(lines, "\n")
}

type scanner struct {
	text  string
	spans []Span
}

// add hides the value between from and to, without a start that says what kind
// of value it is ("Bearer ", "{noop}").
func (s *scanner) add(from, to int) {
	v := s.text[from:to]
	if loc := valueStart.FindStringIndex(v); len(loc) == 2 && loc[1] < len(v) {
		from += loc[1]
	}
	if from < to {
		s.spans = append(s.spans, Span{from, to})
	}
}

func (s *scanner) result() []Span {
	slices.SortFunc(s.spans, func(a, b Span) int {
		if a.Start != b.Start {
			return a.Start - b.Start
		}
		return b.End - a.End
	})
	out := s.spans[:0]
	for _, sp := range s.spans {
		if n := len(out); n > 0 && sp.Start < out[n-1].End {
			out[n-1].End = max(out[n-1].End, sp.End)
			continue
		}
		out = append(out, sp)
	}
	return out
}

var (
	valueStart = regexp.MustCompile(`^(?:\{[A-Za-z0-9@._\-]{1,20}\}|(?i:basic|bearer|token|apikey|digest|oauth|negotiate|ntlm|hmacdigest)\s+)`)
	// filled are the parts of a literal that are filled in from elsewhere.
	filled = regexp.MustCompile(`\$\{[^{}]*\}|#\{[^{}]*\}|\{\{[^{}]*\}\}|\$\([^()]*\)|\\\([^()]*\)|\{[A-Za-z0-9_.!:$\[\]]*\}|%\([A-Za-z_]+\)s|%[sdvq]|<[A-Za-z][^<>]*>|` +
		`\$\{[^{}]*\{[^{}]*\}[^{}]*\}`)
	oneVariable = regexp.MustCompile(`^[$@:][A-Za-z_][A-Za-z0-9_]*$`)
	// algorithm is what stands beside a key in the calls of a library.
	algorithm = regexp.MustCompile(`^(?i:md5|sha-?[0-9/_\-]+|hmac[A-Za-z0-9\-]*|(?:hs|rs|es|ps)(?:256|384|512)|(?:aes|des|desede|tripledes|rc[24]|blowfish|chacha20)(?:[/_\-].*)?|` +
		`utf-?8|utf-?16|hex|base64(?:url)?|ascii|latin-?1|binary|iso-8859-1|pbkdf2.*|bcrypt|argon2[a-z]*|scrypt|none)$`)
	// codeLines is code between two literals of several lines, in an excerpt
	// that starts inside the first.
	codeLines = regexp.MustCompile(`(?m)\)\s*[:;{]?\s*$|\s=\s|^\s*(?:def|class|return|import|from|if|for)\s`)
	// aToken are names of a token that a parser reads (current_token), not of
	// one that opens a door.
	aToken    = regexp.MustCompile(`(?i)(?:^|[._\-])(?:[a-z]+_)?token$`)
	anyWord   = regexp.MustCompile(`^\\?[A-Za-z_]{1,24}$`)
	opensDoor = regexp.MustCompile(`(?i)(?:^|[._\-])(?:access|auth|api|refresh|csrf|user|session|admin|secret|bearer|app|client|id|login|reset|jwt|expected|valid)_token$`)
	// startShown is how the report format hides a long value, publicStart one
	// whose first characters only tell its kind.
	startShown  = regexp.MustCompile(`^[^*]{4}\*{8}$`)
	publicStart = regexp.MustCompile(`^(?:AKIA|ASIA|gh[pousr]_|gith|glpa|xox[a-z]|[sr]k_l|AIza|eyJ.)`)
	// keptInFile is the name of a file the credential is kept in.
	keptInFile     = regexp.MustCompile(`^[A-Za-z0-9_.~/\\\-]*\.(?:properties|json|ya?ml|toml|ini|cfg|conf|config|env|xml|txt|pem|key|crt|cer|p12|pfx|jks|keystore|php|py|js|ts|rb|go|java|cs|asp|jsp|html?|log|sql|db|sqlite|csv|bak)$`)
	credentialWord = regexp.MustCompile(`(?i)pass|secret|token|credential|\bkey\b|mật khẩu`)
	endsInName     = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_\-]*)\s*=\s*['"]?$`)
)

// noSecret reports a literal that holds nothing to hide: empty, hidden before,
// signs only, or a reference to where the value is kept.
func noSecret(v string) bool {
	c := strings.TrimSpace(v)
	rest := filled.ReplaceAllString(c, "")
	if loc := valueStart.FindStringIndex(rest + " "); len(loc) == 2 && loc[1] <= len(rest) {
		rest = rest[loc[1]:]
	}
	rest = strings.TrimSpace(rest)
	if !strings.ContainsFunc(rest, func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r >= utf8.RuneSelf
	}) {
		return true
	}
	switch strings.ToLower(rest) {
	case "basic", "bearer", "token", "digest", "apikey":
		return true
	}
	if startShown.MatchString(rest) && !publicStart.MatchString(rest) {
		return false // four characters of a password are not for show
	}
	if isMask(rest) || oneVariable.MatchString(rest) || keptInFile.MatchString(rest) {
		return true
	}
	if fewDigits.MatchString(rest) || version.MatchString(rest) || rest[0] == '{' || rest[0] == '[' {
		return noValue[strings.ToLower(rest)] || strings.EqualFold(rest, "[redacted]") || strings.EqualFold(rest, "[hidden]")
	}
	return harmless(rest, kindConfig)
}

// saysSomething reports a literal that speaks of a credential and is none
// ("Your password", "Password:").
func saysSomething(v string) bool {
	c := strings.TrimSpace(v)
	return credentialWord.MatchString(c) && (strings.ContainsAny(c, " \t") || strings.HasSuffix(c, ":"))
}

// pairNames are the names whose value a neighbor names: name = "DB_PASSWORD",
// value = "x".
var (
	pairNames  = wordSet("name key id")
	pairValues = wordSet("value val default defaultvalue default_value")
	// listName is a list of credentials. Lists called tokens or secrets are
	// more often words of a parser or names of secrets.
	listName = regexp.MustCompile(`(?i)(?:^|[._\-])(?:passwords|passwds|pwds|passphrases|api[._\-]?keys)$`)
	// A password of digits; the other names more often have a number that counts.
	longNumber   = regexp.MustCompile(`^[0-9]{4,}$`)
	passwordName = regexp.MustCompile(`(?i)(?:pass|passwd|password|passcode|passphrase|pwd)$`)
	typeWord     = regexp.MustCompile(`^(?i:string|str|byte|char|varchar|text|nvarchar|cstring|nsstring|var)$`)
)

// operand is a name or a literal in an expression.
type operand struct {
	set  bool
	name string // the path of a name, or the content of a literal
	lit  int    // the place in scan.lits, -1 for anything else
}

func (o operand) credential() bool { return o.set && o.lit < 0 && isShownName(valueOwner(o.name)) }

// valueOwner takes the last parts of a path away that stand for the value
// itself: password.value, password.Text.
func valueOwner(p string) string {
	for {
		before, last := lastPart(p)
		if before == "" || !passThrough[strings.ToLower(last)] {
			return p
		}
		p = before
	}
}

// literal is a quoted literal that may be a value.
type literal struct {
	from, to int // its content
	in       *frame
	arg      int
	target   string // the name it is assigned to
	compared bool
	skip     bool // the name of a pair, or an index
	hide     bool
}

// frame is what stands between two brackets; the outermost one is the text.
type frame struct {
	parent *frame
	open   byte
	fn     string  // path of the function called, for "("
	on     operand // what the function is called on
	index  bool    // "[" behind a name
	wraps  bool    // gives its content back: []byte("x"), ("x")
	list   string  // the name this list is assigned to
	into   string  // the name what this call gives back is assigned to
	pair   bool    // name = "..." in this frame names a credential
	at     int     // the argument of parent it stands in
	arg    int
	args   []operand // the last operand of each argument
	elem
}

// elem is the state of one element: an argument, a pair or a statement.
type elem struct {
	target  string  // what the next literal is assigned to
	typed   bool    // target stands before a ":"
	once    bool    // target counts for the next operand only
	left    operand // the operand before
	before  operand // the operand before that, with nothing between them
	compare operand // the left side of a comparison
	asked   int     // open "?" of a conditional
}

type tokenKind byte

const (
	tokStart tokenKind = iota
	tokName
	tokNumber
	tokLiteral
	tokSign
	tokOpen
	tokClose
	tokNext
)

type token struct {
	kind     tokenKind
	from, to int // for a literal: its content
	newline  bool
}

type scan struct {
	*scanner
	end  int
	lits []literal
	top  *frame
	last token // the token before
	// fn is the name that stands directly before "(", on what it is called on.
	fn string
	on operand
	// openTick: no ` behind the last one that was read ends a literal.
	openTick bool
}

// read finds the values in text[from:to].
func (s *scanner) read(from, to, depth int) {
	c := &scan{scanner: s, end: to, top: &frame{}}
	pos := from
	tok, pos := c.token(pos)
	for tok.kind != tokStart {
		var next token
		var after int
		if tok.kind == tokLiteral && tok.to > to {
			tok.to = to
		}
		next, after = c.token(pos)
		c.take(tok, next)
		c.last, tok, pos = tok, next, after
	}
	for c.top.parent != nil {
		c.close() // the text ends inside brackets
	}
	c.decide()
	for i := range c.lits {
		l := &c.lits[i]
		v := s.text[l.from:l.to]
		switch {
		case l.hide && isCookie(l.target):
			s.cookies(l.from, l.to)
		case l.hide:
			s.add(l.from, l.to)
		case len(v) < 4:
		default:
			if strings.Contains(v, "=") && (!strings.Contains(v, "\n") || !codeLines.MatchString(v)) {
				s.pairs(l.from, l.to)
			}
			if depth < maxNested && strings.ContainsAny(v, "\"'`") && worthReading(lowered(v)) {
				s.read(l.from, l.to, depth+1)
			}
		}
	}
}

func isNameStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '$' || c == '@' || c >= utf8.RuneSelf
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isNamePart(c byte) bool { return isNameStart(c) && c != '@' || isDigit(c) }

// signs are the signs of more than one character, longest first.
var signs = []string{"===", "!==", "||=", "??=", "==", "!=", "<>", "=>", ":=", "||", "??", "?:", "&&", "+=", ".=", "=~", "<=", ">="}

// token reads the next token from i on. Its kind is tokStart at the end.
func (c *scan) token(i int) (token, int) { //nolint:cyclop // one case for each token
	t, newline := c.text, false
	for i < c.end {
		switch ch := t[i]; {
		case ch == '\n':
			newline = true
			i++
		case ch == ' ', ch == '\t', ch == '\r':
			i++
		case ch == '\\' && i+1 < c.end && (t[i+1] == '\n' || t[i+1] == '\r'):
			i += 2 // the statement goes on
		case ch == '"', ch == '\'', ch == '`', ch == '\\' && i+1 < c.end && (t[i+1] == '"' || t[i+1] == '\''):
			if from, to, next, ok := c.quoted(i); ok {
				return token{tokLiteral, from, to, newline}, next
			} else {
				i = next
			}
		case isNameStart(ch), ch == '-' && i+2 < c.end && t[i+1] == '-' && isNameStart(t[i+2]) && (i == 0 || !isNamePart(t[i-1])):
			end := c.nameEnd(i)
			if end < c.end && (t[end] == '"' || t[end] == '\'') && isLiteralPrefix(t[i:end]) {
				i = end
				continue
			}
			return token{tokName, i, end, newline}, end
		case isDigit(ch):
			end := i
			for end < c.end && (isNamePart(t[end]) || t[end] == '.') {
				end++
			}
			return token{tokNumber, i, end, newline}, end
		case ch == '(', ch == '[', ch == '{':
			return token{tokOpen, i, i + 1, newline}, i + 1
		case ch == ')', ch == ']', ch == '}':
			return token{tokClose, i, i + 1, newline}, i + 1
		case ch == ',', ch == ';':
			return token{tokNext, i, i + 1, newline}, i + 1
		default:
			for _, s := range signs {
				if strings.HasPrefix(t[i:c.end], s) {
					return token{tokSign, i, i + len(s), newline}, i + len(s)
				}
			}
			return token{tokSign, i, i + 1, newline}, i + 1
		}
	}
	return token{}, i
}

// nameEnd returns the end of a name with its path: a.b, $a->b, A::B, a-b.
func (c *scan) nameEnd(i int) int {
	t := c.text
	for i < c.end && (t[i] == '-' || t[i] == '@') {
		i++
	}
	for i < c.end {
		switch {
		case isNamePart(t[i]):
			i++
		case i+1 < c.end && (t[i] == '.' || t[i] == '-') && isNameStart(t[i+1]) && t[i+1] != '@':
			i++
		case i+2 < c.end && (t[i:i+2] == "->" || t[i:i+2] == "::" || t[i:i+2] == "?.") && isNameStart(t[i+2]):
			i += 2
		default:
			return i
		}
	}
	return i
}

func isLiteralPrefix(raw string) bool {
	switch strings.ToLower(raw) {
	case "b", "r", "u", "f", "l", "n", "e", "x", "rb", "br", "fr", "rf", "u8", "$", "$@", "@$", "@":
		return true
	}
	return false
}

// quoted reads the literal that starts at i. ok is false when none does, and
// next is then where to go on.
func (c *scan) quoted(i int) (from, to, next int, ok bool) {
	t := c.text[:c.end]
	if t[i] == '\\' { // code inside a literal: \"name\": \"value\"
		q := t[i : i+2]
		if n := strings.Index(t[i+2:], q); n >= 0 && !strings.Contains(t[i+2:i+2+n], "\n") {
			return i + 2, i + 2 + n, i + 4 + n, true
		}
		return 0, 0, i + 2, false
	}
	q := t[i]
	if q == '\'' && i > 0 && isNamePart(t[i-1]) && !c.afterPrefix(i) {
		return 0, 0, i + 1, false // an apostrophe
	}
	if q == '\'' && i > 0 && t[i-1] == '&' {
		return 0, 0, i + 1, false // a lifetime
	}
	if three := strings.Repeat(string(q), 3); strings.HasPrefix(t[i:], three) {
		if q == '`' {
			return 0, 0, i + 3, false // a code block
		}
		if n := strings.Index(t[i+3:], three); n >= 0 {
			return i + 3, i + 3 + n, i + 6 + n, true
		}
		return i + 3, c.end, c.end, isShownName(c.top.target)
	}
	start := i + 1
	if q == '`' && c.openTick {
		start = len(t) // read before: what is between is escaped, so this one finds no end either
	}
	for j := start; j < len(t); j++ {
		switch {
		case t[j] == '\\':
			j++
		case t[j] == q:
			return i + 1, j, j + 1, true
		case t[j] == '\n' && q != '`':
			return 0, 0, i + 1, false
		}
	}
	// The excerpt ends inside the literal.
	c.openTick = c.openTick || q == '`'
	if q == '`' && !isShownName(c.top.target) {
		return 0, 0, i + 1, false
	}
	return i + 1, c.end, c.end, true
}

// afterPrefix reports a quote behind the start of a literal (b'x').
func (c *scan) afterPrefix(i int) bool {
	from := i
	for from > 0 && isNamePart(c.text[from-1]) {
		from--
	}
	return isLiteralPrefix(c.text[from:i])
}

func (c *scan) str(t token) string { return c.text[t.from:t.to] }

// take moves on by one token. next is the one behind it.
func (c *scan) take(t, next token) {
	f := c.top
	if t.newline && f.open != '(' && f.open != '[' && c.endsHere(t) {
		f.elem = elem{}
	}
	switch t.kind {
	case tokName:
		c.name(t, next)
	case tokNumber:
		if c.last.kind == tokSign && isShownName(f.target) && longNumber.MatchString(c.str(t)) && passwordName.MatchString(f.target) {
			c.add(t.from, t.to)
		}
		c.operand(operand{set: true, lit: -1})
	case tokLiteral:
		c.literal(t, next)
	case tokSign:
		c.sign(t)
	case tokOpen:
		c.open(t)
	case tokClose:
		c.close()
	case tokNext:
		c.nextElement()
	}
}

// endsHere reports that the line break before t ends the statement.
func (c *scan) endsHere(t token) bool {
	switch c.last.kind {
	case tokSign, tokOpen, tokNext, tokStart:
		return false
	}
	return t.kind != tokSign || !strings.ContainsAny(c.str(t)[:1], "+.?|:&=")
}

func (c *scan) afterSign() bool {
	switch c.last.kind {
	case tokName, tokNumber, tokLiteral, tokClose:
		return false
	}
	return true
}

var pathSigns = strings.NewReplacer("->", ".", "::", ".", "?.", ".")

// lastPart splits a path before its last part.
func lastPart(p string) (before, last string) {
	if i := strings.LastIndexByte(p, '.'); i >= 0 {
		return p[:i], p[i+1:]
	}
	return "", p
}

// words of a language that are no operand.
var wordsBetween = wordSet("new await return const let var val final static public private protected readonly export def if elif elsif unless when while " +
	"and not is in then throw yield mut dyn typeof func fun function")

func (c *scan) name(t, next token) {
	raw, f := c.str(t), c.top
	lower := strings.ToLower(raw)
	switch {
	case lower == "or" || lower == "else":
		c.orElse()
		return
	case (lower == "eq" || lower == "ne") && f.left.set && next.kind != tokSign && next.kind != tokOpen:
		f.compare = f.left
		return
	case lower == "in" && f.left.credential(): // password in ["x", "y"]
		f.target, f.typed, f.once = f.left.name, false, true
		return
	case wordsBetween[lower] && next.kind != tokSign:
		return
	}
	if c.last.kind == tokLiteral {
		f.target, f.compare, f.asked = "", operand{}, 0 // the next attribute
	}
	p := pathSigns.Replace(raw)
	c.on = operand{}
	if c.last.kind == tokSign && c.text[c.last.from] == '.' && c.last.to-c.last.from == 1 && f.left.set {
		c.on = f.left
		p = f.left.name + "." + p
		if f.left.lit >= 0 {
			_, p = lastPart(p)
		}
	} else if before, _ := lastPart(p); before != "" {
		c.on = operand{set: true, name: before, lit: -1}
	}
	if next.kind == tokOpen && c.text[next.from] == '(' && !next.newline {
		c.fn = p
		return
	}
	c.operand(operand{set: true, name: p, lit: -1})
}

func (c *scan) operand(o operand) {
	f := c.top
	if f.compare.set {
		c.compared(f.compare, o)
		f.compare = operand{}
	}
	f.before = operand{}
	if f.left.set && !c.afterSign() {
		f.before = f.left
	}
	f.left = o
	if f.once {
		f.target, f.once = "", false
	}
}

// compared hides a literal that is compared with a credential.
func (c *scan) compared(a, b operand) {
	for _, p := range [2][2]operand{{a, b}, {b, a}} {
		if p[0].set && p[0].lit >= 0 {
			l := &c.lits[p[0].lit]
			v := c.text[l.from:l.to]
			l.compared = true
			l.hide = l.hide || p[1].credential() && !noSecret(v) && (!anyWord.MatchString(v) || !readByParser(p[1].name))
		}
	}
}

// readByParser reports a name such as current_token or token.value, which is
// compared with a word of a language.
func readByParser(name string) bool {
	owner := valueOwner(name)
	s := camelBorder.ReplaceAllString(strings.TrimLeft(owner, "$@"), "${1}_${2}")
	_, last := lastPart(s)
	if !aToken.MatchString(last) || opensDoor.MatchString(s) {
		return false
	}
	return owner != name || !strings.EqualFold(last, "token")
}

func (c *scan) literal(t, next token) {
	f := c.top
	if f.typed && c.last.kind == tokName && !wordsBetween[strings.ToLower(c.str(c.last))] {
		f.target = "" // a sentence after a colon
	}
	l := literal{from: t.from, to: t.to, in: f, arg: f.arg, target: f.target}
	if next.kind == tokSign && !f.left.set && !f.compare.set && f.asked == 0 {
		switch c.str(next) {
		case ":", "=>", "=":
			l.skip = true
		}
	}
	if l.target == "" {
		l.target = f.list
	}
	name := c.str(t)
	if before, last := lastPart(f.target); pairNames[strings.ToLower(last)] && before == "" && isShownName(name) {
		f.pair = true
	}
	c.lits = append(c.lits, l)
	c.operand(operand{set: true, name: name, lit: len(c.lits) - 1})
	if len(name) > 128 {
		f.left.name = ""
	}
}

func (c *scan) sign(t token) {
	f := c.top
	switch s := c.str(t); s {
	case "=", ":=", "=>", "+=", ".=", "||=", "??=":
		name := f.left
		switch {
		case s == "=>" && c.last.kind == tokClose && c.text[c.last.from] == ')':
			name = operand{} // the arguments of a function
		case s == "=" && f.typed && isShownName(f.target) && !isShownName(name.name):
			name = operand{set: true, name: f.target, lit: -1} // a name with a type
		case typeWord.MatchString(name.name) && isShownName(f.before.name):
			name = f.before // password string = "x"
		}
		f.elem = elem{target: valueOwner(name.name), left: name}
	case ":", "?:":
		if s == ":" && f.asked > 0 {
			f.asked--
			return
		}
		if s == "?:" && f.target != "" {
			return
		}
		f.elem = elem{target: f.left.name, typed: true, left: f.left}
	case "==", "===", "!=", "!==", "<>":
		f.compare = f.left
	case "||", "??":
		c.orElse()
	case "?":
		f.asked++
	case "+", ".", "&":
		if l := f.left.lit; f.left.set && l >= 0 {
			if m := endsInName.FindStringSubmatch(c.text[c.lits[l].from:c.lits[l].to]); len(m) == 2 && isShownName(m[1]) {
				f.target, f.once = m[1], true
			}
		}
	case ">":
		if c.last.kind == tokLiteral {
			f.elem = elem{}
		}
	}
}

// orElse is what stands between a value and what is used without it.
func (c *scan) orElse() {
	f := c.top
	f.compare = operand{}
	if f.target == "" && f.left.credential() {
		f.target, f.once = f.left.name, true
	}
}

func (c *scan) open(t token) {
	f := c.top
	in := &frame{parent: f, at: f.arg, open: c.text[t.from], into: f.target}
	direct := c.last.kind == tokName && !wordsBetween[strings.ToLower(c.str(c.last))] || c.last.kind == tokClose || c.last.kind == tokLiteral
	switch in.open {
	case '(':
		if c.last.kind == tokName && c.fn != "" {
			in.fn, in.on = c.fn, c.on
			_, last := lastPart(in.fn)
			in.wraps = wrapping[strings.ToLower(last)]
		} else {
			in.wraps = true
		}
		if in.wraps {
			in.target = f.target
			if in.fn == "" && f.target == "auth" {
				in.list = f.target // auth=("app", "x")
			}
		}
	case '[', '{':
		in.index = in.open == '[' && direct && !t.newline
		if !in.index && (listName.MatchString(camelBorder.ReplaceAllString(f.target, "${1}_${2}")) || !f.typed && isShownName(f.target) && f.left.name != "") {
			in.list = f.target
		}
	}
	c.fn, c.on = "", operand{}
	c.top = in
}

func (f *frame) nextArg() {
	f.args = append(f.args, f.left)
	f.arg++
	f.elem = elem{}
}

func (c *scan) nextElement() {
	c.top.nextArg()
}

// close ends the innermost bracket; what it holds becomes an operand.
func (c *scan) close() {
	in := c.top
	if in.parent == nil {
		in.elem = elem{}
		return
	}
	last := in.left
	in.nextArg()
	c.top = in.parent
	f := c.top
	o := operand{set: true, lit: -1}
	switch in.open {
	case '(':
		_, fn := lastPart(in.fn)
		lower := strings.ToLower(fn)
		if comparing[lower] && in.on.set && in.on.lit >= 0 { // a comparison called on the text
			for _, a := range in.args {
				c.compared(in.on, a)
			}
		}
		switch {
		case in.wraps && len(in.args) == 1 && last.set:
			o = last
		case in.on.set && passThrough[lower] && !in.args[0].set:
			o = in.on
		case in.args[0].lit >= 0 && in.args[0].set && takesName[lower]:
			o.name = in.args[0].name // the setting that is read
		case in.fn != "":
			o.name = in.fn
		}
	case '[':
		if in.index {
			o.name = f.left.name
			if last.set && last.lit >= 0 && len(in.args) == 1 {
				c.lits[last.lit].skip = true
				o.name = last.name
			}
			f.left = operand{}
		}
	case '{':
		if f.open != '(' && f.open != '[' {
			f.elem = elem{}
			return
		}
	}
	c.operand(o)
}

// decide says which literals are values of a credential.
func (c *scan) decide() {
	for i := range c.lits {
		l := &c.lits[i]
		if l.hide || l.skip || l.compared {
			continue
		}
		v := c.text[l.from:l.to]
		if in := l.in; in.wraps && len(in.args) > 1 && in.args[0].lit >= 0 && isShownName(in.args[0].name) {
			l.target = "" // a name and its value, not one value: String("password", "x")
		}
		f, arg := l.in, l.arg
		for f.wraps && len(f.args) == 1 && f.parent != nil && l.target == "" {
			f, arg = f.parent, f.at
		}
		// What surrounds the literal is the cheaper question.
		l.hide = c.isValue(l, f, arg, v) && !noSecret(v) && (!strings.Contains(v, "\n") || !codeLines.MatchString(v))
	}
}

// isValue reports whether the literal v, argument arg of f, is the value of a
// credential.
func (c *scan) isValue(l *literal, f *frame, arg int, v string) bool { //nolint:cyclop // one decision table, read top to bottom
	if l.target != "" {
		_, last := lastPart(l.target)
		last = strings.ToLower(last)
		switch {
		case last == "auth":
			return l.in.open == '(' && arg == 1
		case l.target == l.in.list, isShownName(l.target):
			return !saysSomething(v)
		case isHeaderName(last):
			return true
		case pairValues[last]:
			return !saysSomething(v) && (f.pair || f.open == '(' && arg > 0 && f.args[0].set && f.args[0].lit >= 0 && isShownName(f.args[0].name))
		}
		return false
	}
	if arg > 0 && arg <= len(f.args) {
		if before := f.args[arg-1]; before.set && before.lit >= 0 && strings.HasPrefix(before.name, "-") && isShownName(before.name) {
			return true // "--password", "x"
		}
	}
	if f.fn == "" || algorithm.MatchString(v) {
		return false
	}
	before, fn := lastPart(f.fn)
	lower := strings.ToLower(fn)
	if arg > 0 && takesName[lower] {
		if before := f.args[arg-1]; before.set && before.lit >= 0 && (isShownName(before.name) || isHeaderName(before.name)) {
			return !saysSomething(v)
		}
	}
	if arg > 0 && arg == len(f.args)-1 && lookups[lower] && isShownName(f.into) {
		return !saysSomething(v) // what is used when the lookup finds nothing
	}
	for _, call := range credentialCalls[lower] {
		if call.fits(strings.ToLower(before), arg, len(f.args)) && (lower != "connect" || !strings.ContainsAny(v, " /")) {
			return true
		}
	}
	if comparing[lower] {
		if f.on.credential() {
			return true
		}
		for i, a := range f.args {
			if i != arg && a.credential() {
				return true
			}
		}
		return false
	}
	return arg == len(f.args)-1 && takesCredential(fn) && !saysSomething(v)
}
