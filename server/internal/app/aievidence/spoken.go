package aievidence

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Login data in the words of a person: a comment, a description, advice. It
// uses the rules that evidence uses (spokenRE, spoken2RE) and adds what only
// prose needs: ordinary advice about passwords has to stay.
var (
	// nameRE is a word for a password; what follows it is read by stated.
	nameRE = regexp.MustCompile(`(?i)(?:passwords?|passwd|passcode|passphrase|pass|pwd|mk|mật khẩu|mat khau|contraseña|mot de passe|passwort)`)
	// changeRE is a change of a value, before "to" or "thành".
	changeRE = regexp.MustCompile(`(?i)(?:^|[^\p{L}])(?:change[ds]?|changing|reset(?:s|ting)?|set(?:s|ting)?|update[ds]?|updating|đổi|đặt|chuyển)(?:$|[^\p{L}])`)
	// knownRE are names of algorithms, weaknesses and versions, no passwords.
	knownRE = regexp.MustCompile(`(?i)^(?:(?:sha|md|utf|base|pbkdf|argon|oauth|http|ipv|tls|ssl|aes|rsa|cve|cwe)[-_]?\d[\w.-]*|v?\d+(?:\.\d+)+)$`)
	// statedRE: what stands before the value says that the value follows.
	statedRE = regexp.MustCompile(`(?i)(?:[:="']|(?:^|\s)(?:is|was|là|es|est|ist)\s)\s*$`)
	nextRE   = regexp.MustCompile(`^\s*(\S+)`)
)

// ordinaryWords follow "is" or ":" in advice and are no password.
var ordinaryWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`minimum maximum least should must may can will shall use uses using please see
		username user login value description field it there here then than which who how whether
		any all each every some such something none
		hãy nên tối độ ít dài vẫn đang sẽ lưu gửi mã thiếu quản người của theo khi nếu để vì do tại
		a an the this that these those its their your one same
		not no never now also still always only too very more less and or
		of to in on at from with by for when if what be being been
		required optional mandatory needed recommended possible unknown
		weak strong short long easy easily simple insufficient vulnerable
		secure insecure unsafe safe plain plaintext cleartext clear
		stored saved kept written logged sent transmitted passed returned displayed disclosed
		exposed visible leaked obtained provided included accepted rejected
		set unset empty blank missing default hashed encrypted encoded protected
		used reused known predictable hardcoded hard-coded compared checked validated
		changed unchanged reset expired correct incorrect wrong invalid valid enabled disabled
		bắt yếu mạnh mặc trống rỗng sai đúng không được bị quá một cái thông dữ chuỗi
		điều yêu cần phải đã chưa gì`) {
		m[w] = true
	}
	return m
}()

// MaskSpoken takes out a password that a text states in words.
func MaskSpoken(s string) string {
	var edits []edit
	find := func(re *regexp.Regexp, accept func(before, value string) bool) {
		for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
			if strings.HasSuffix(s[:m[0]], "/etc/") {
				continue // "/etc/passwd was found"
			}
			start, end := m[2], m[3]
			// "Password is: X": the colon is not the value. In "est X",
			// spoken2RE reads "es" and takes the "t" for the value.
			if v := s[start:end]; v == ":" || v == "=" || v == "t" && strings.HasSuffix(strings.ToLower(s[m[0]:start]), "es") {
				n := nextRE.FindStringSubmatchIndex(s[end:])
				if n == nil {
					continue
				}
				start, end = end+n[2], end+n[3]
			}
			value := s[start:end]
			// What is masked already stays as it is.
			if strings.HasPrefix(strings.TrimLeft(value, "\"'*`_("), "[") {
				continue
			}
			word := strings.TrimFunc(value, func(r rune) bool { return unicode.IsPunct(r) || unicode.IsSymbol(r) })
			if word != "" && accept(s[m[0]:start], value) {
				edits = append(edits, edit{start: start, end: end, mark: loginMark})
			}
		}
	}
	said := func(before, value string) bool {
		if !statedRE.MatchString(before) {
			return looksSecret(value)
		}
		word := strings.ToLower(strings.TrimFunc(value, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }))
		return !ordinaryWords[word] && !isFlag(word)
	}
	find(spokenRE, said)
	find(spoken2RE, said)
	edits = append(edits, stated(s)...)
	if len(edits) == 0 {
		return s
	}
	return apply(s, edits, -1, -1).text
}

// How far a value is looked for behind its name. They keep the work linear in
// the length of the text, whatever it holds.
const (
	maxBetween = 5   // words between the name and "is" or ":"
	maxBare    = 2   // words between the name and a value without them
	maxValue   = 256 // bytes of one word
	maxQuote   = 512 // bytes of a quoted value
	maxBefore  = 48  // bytes in front of the name, for a change
)

// stated finds the values that follow a word for a password on its line: after
// "is", ":" and the like, also with a few words between, after a change ("set
// to X"), in quotes, in Markdown marks and in a table. When in doubt, a plain
// word is taken out.
func stated(s string) []edit {
	var out []edit
	for _, m := range nameRE.FindAllStringIndex(s, -1) {
		if !wholeWord(s, m[0], m[1]) {
			continue
		}
		if e, ok := valueAfter(s, m[0], m[1]); ok {
			out = append(out, e)
		}
	}
	return out
}

// wholeWord: "bypass", "password-protected" and "/etc/passwd" name no password.
func wholeWord(s string, start, end int) bool {
	before, _ := utf8.DecodeLastRuneInString(s[:start])
	after, _ := utf8.DecodeRuneInString(s[end:])
	part := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	if part(before) || before == '/' || before == '.' || before == '-' || part(after) || after == '-' {
		return false
	}
	// "password_policy" is a name of something else; "__Password__" is Markdown.
	rest := strings.TrimLeft(s[end:], "_")
	next, _ := utf8.DecodeRuneInString(rest)
	return len(rest) == len(s)-end || !part(next)
}

func valueAfter(s string, start, end int) (edit, bool) {
	r := newReader(s, start, end)
	// Every turn moves r.p forward; the count bounds runs of marks.
	for turn := 0; turn < 64 && r.p < len(s); turn++ {
		c, size := utf8.DecodeRuneInString(s[r.p:])
		switch {
		case strings.HasPrefix(s[r.p:], "[REDACTED]") || strings.HasPrefix(s[r.p:], "[removed:"):
			return edit{}, false // masked already
		case r.connector(c):
		case c == '\n':
			// "Password:" with the value on the next line.
			if !r.follows || r.words > 0 {
				return edit{}, false
			}
			r.p += size
		case r.follows && quoteEnd(c) != 0:
			if e, ok := quotedValue(s, r.p+size, quoteEnd(c)); ok {
				return e, true
			}
			r.p += size
		case strings.ContainsRune(" \t\r*_\"'`()[]“”‘’~>", c):
			r.p += size
		case !r.follows && strings.ContainsRune(".,;!?|", c):
			return edit{}, false
		default:
			if e, found, stop := r.word(); found || stop {
				return e, found
			}
		}
	}
	return edit{}, false
}

// reader walks from a password word to its value.
type reader struct {
	s    string
	p    int
	name string
	// short: "pass" and "pwd" are ordinary words, so only what stands right
	// behind them counts.
	short, table bool
	// follows: "is", ":" or the like was read; change: the value is set anew.
	follows, change bool
	words           int
}

func newReader(s string, start, end int) *reader {
	from := runeBack(s, max(start-maxBefore, 0))
	line := strings.LastIndexByte(s[from:start], '\n')
	name := strings.ToLower(s[start:end])
	return &reader{s: s, p: end, name: name, short: name == "pass" || name == "pwd", //nolint:goconst // words of a password
		table: strings.HasPrefix(strings.TrimSpace(s[from+line+1:start]), "|"), change: changeRE.MatchString(s[from:start])}
}

// connector reads a mark that says the value follows.
func (r *reader) connector(c rune) bool {
	switch {
	case c == ':' || c == '=' || c == '→' || c == '|' && r.table:
		r.p += utf8.RuneLen(c)
	case strings.HasPrefix(r.s[r.p:], "->"):
		r.p += 2
	default:
		return false
	}
	r.follows = true
	return true
}

// says reports whether a word says that the value follows.
func (r *reader) says(word string) bool {
	switch word {
	case "is", "was", "là", "es", "est", "ist":
		return true
	case "la":
		return r.name == "mat khau"
	case "to", "thành", "sang":
		return r.change
	}
	return false
}

// word reads one word: the value (found), or one between the name and it. stop
// says that no value is looked for any further.
func (r *reader) word() (e edit, found, stop bool) {
	end := wordStop(r.s, r.p, r.follows)
	token := r.s[r.p:end]
	word := strings.ToLower(strings.TrimFunc(token, func(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsDigit(c) }))
	value := edit{start: r.p, end: end, mark: loginMark}
	r.p = end
	switch {
	case r.follows:
		if word != "" && !ordinaryWords[word] && !isFlag(word) && !knownRE.MatchString(word) && (!r.short || len(token) >= 4) {
			return value, true, false
		}
		r.follows = false
	case r.says(word):
		r.follows = true
		return edit{}, false, false
	case r.words <= maxBare && (!r.short || r.words == 0) && looksSecret(token):
		return value, true, false
	}
	r.words++
	r.change = r.change || changeRE.MatchString(word)
	between := maxBetween
	if r.short {
		between = 0
	}
	return edit{}, false, r.words > between || strings.ContainsAny(token[len(token)-1:], ".,;!?")
}

// wordStop is where the word at p ends: a value at a space, a word between also
// at a mark.
func wordStop(s string, p int, value bool) int {
	ends := " \t\r\n"
	if !value {
		ends += ":=()[]*`\"|"
	}
	window := s[p:min(len(s), p+maxValue)]
	if i := strings.IndexAny(window, ends); i > 0 {
		return p + i
	}
	return p + len(window[:runeBack(window+" ", len(window))])
}

func quoteEnd(r rune) rune {
	switch r {
	case '"', '\'', '`':
		return r
	case '“':
		return '”'
	case '‘':
		return '’'
	}
	return 0
}

// quotedValue is all of a quoted value on its line, spaces included.
func quotedValue(s string, p int, closing rune) (edit, bool) {
	window := s[p:min(len(s), p+maxQuote)]
	if i := strings.IndexByte(window, '\n'); i >= 0 {
		window = window[:i]
	}
	i := strings.IndexRune(window, closing)
	if i <= 0 || strings.HasPrefix(window, "[") {
		return edit{}, false
	}
	return edit{start: p, end: p + i, mark: loginMark}, true
}

// looksSecret: a value that no sentence would have at this place.
func looksSecret(v string) bool {
	v = strings.Trim(v, "\"'*`_().,;:!?")
	if knownRE.MatchString(v) || len(v) < 6 || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "-") || strings.Contains(v, "://") {
		return false
	}
	return strings.ContainsFunc(v, unicode.IsLetter) && strings.ContainsAny(v, "0123456789!@#$%^&*")
}
