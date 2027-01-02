package safetext

import (
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/pkg/codesecret"
)

// RedactionPlaceholder replaces every secret RedactSecrets finds.
const RedactionPlaceholder = "[REDACTED]"

// MaxBriefRunes caps operator-written guidance (a mobilization brief, an
// epic description) appended to a ticket, well inside the trackers' body
// limits even after the finding description.
const MaxBriefRunes = 8000

// pemBlockRE matches a whole private key block, header to footer, body
// included. pemOpenRE then catches a block whose footer is missing (a
// truncated description): from the header to the end of its base64 run.
var (
	pemBlockRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	pemOpenRE  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:[ \t]*(?:` + pemBreak + `|\r?\n?)(?:[A-Za-z0-9+/=:\- \t,]*` + pemBreak + `)*[A-Za-z0-9+/=]*)?`)
)

// secretShapes match credential formats by shape alone. Conservative: high
// confidence formats only, so benign text is left alone.
var secretShapes = []*regexp.Regexp{
	// AWS access key ids (long-term AKIA, temporary ASIA, and the other
	// principal prefixes).
	regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b`),
	// JSON Web Tokens (header.payload.signature, base64url).
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
	// GitHub tokens: classic, OAuth, user-to-server, server-to-server,
	// refresh, and fine-grained.
	regexp.MustCompile(`\bgh[pousr]_[0-9A-Za-z]{20,}\b`),
	regexp.MustCompile(`\bgithub_pat_[0-9A-Za-z_]{20,}\b`),
	// Slack tokens and app-level tokens.
	regexp.MustCompile(`\bxox[abeprs]-[0-9A-Za-z-]{10,}\b`),
	regexp.MustCompile(`\bxapp-[0-9A-Za-z-]{10,}\b`),
	// Google API keys and OAuth access tokens.
	regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`),
	regexp.MustCompile(`\bya29\.[0-9A-Za-z\-_]{20,}`),
}

// nextFieldRE matches what stands where the value of a name would be when the
// value is empty: the next field, on the same line (password=&next=/home) or, for
// nextLineRE, on a line below.
var (
	nextFieldRE = regexp.MustCompile(`^[&;,][A-Za-z0-9_.\-]{1,64}=`)
	nextLineRE  = regexp.MustCompile(`^(?:["']?[A-Za-z_][A-Za-z0-9_.\-]{0,64}["']?[ \t]*(?::\s|=[^=\s])|\[[A-Za-z][A-Za-z0-9_.\-]{0,64}\]\s)`)
)

// minAssigned is the length from which the value of a secret key is masked.
const minAssigned = 4

// maxQuoted bounds the search for a closing quote, so a text full of open ones
// is still read in one go.
const maxQuoted = 4096

// bearerRE matches an Authorization header value (any of the token schemes,
// a quoted JSON member too) or a "Bearer <token>". The placeholder is a
// token too, so a second pass leaves masked text as it is.
var bearerRE = regexp.MustCompile(`(?i)\b(authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token|negotiate|ntlm)?\s*|bearer\s+)((?:\[REDACTED\])?[A-Za-z0-9\-._~+/]{8,}=*|\[REDACTED\])`)

// linkUserRE matches the user part of a link, scheme://user:password@host, also
// with the slashes escaped as in JSON (:\/\/). A port, or an "@" in a path or
// query, is behind the user part. The password is always a secret, the user name
// only when LinkUserIsSecret says so.
var linkUserRE = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*:(?:\\?/){2}([^\s/\\?#"'<>@:]*)(?::([^\s/?#"'<>]*))?@`)

// hostRE is a host name. One in front of the "@" of a link is there to deceive,
// and a reader has to see it.
var hostRE = regexp.MustCompile(`^(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,24}$`)

// minLinkToken is the length from which a user name in a link can be a token.
const minLinkToken = 20

// LinkUserIsSecret reports whether the user name of a link is an access token:
// beside a password that is empty or a word the git hosts know for it, or by its
// look, long and with letters and digits. An e-mail address and a host are none.
func LinkUserIsSecret(user, password string, hasPassword bool) bool {
	switch strings.ToLower(password) {
	case "x-oauth-basic", "x-token-auth":
		return true
	case "":
		if hasPassword {
			return true
		}
	}
	return len(user) >= minLinkToken && strings.ContainsAny(user, "0123456789") &&
		strings.ContainsFunc(user, func(r rune) bool { return r|0x20 >= 'a' && r|0x20 <= 'z' }) &&
		!strings.Contains(user, "%40") && !strings.Contains(user, "@") && !hostRE.MatchString(user)
}

// linkSecrets returns the secrets in the user parts of links; links are the
// matches of linkUserRE.
func linkSecrets(text string, links [][]int) []SecretSpan {
	var out []SecretSpan
	for _, m := range links {
		password := ""
		if m[4] >= 0 {
			password = text[m[4]:m[5]]
		}
		if m[3] > m[2] && LinkUserIsSecret(text[m[2]:m[3]], password, m[4] >= 0) {
			out = append(out, SecretSpan{Start: m[2], End: m[3], Kind: kindCredential})
		}
		if password != "" {
			out = append(out, SecretSpan{Start: m[4], End: m[5], Kind: kindCredential})
		}
	}
	return out
}

// SecretSpan is one secret value FindSecrets found: text[Start:End] is the
// value (a header name or assignment key around it is not part of the span),
// Kind a stable type name ("private_key", "aws_access_key", "jwt", ...).
type SecretSpan struct {
	Start, End int
	Kind       string
}

// shapeKinds names secretShapes, index by index.
var shapeKinds = []string{
	"aws_access_key", "jwt", "github_token", "github_token", "slack_token",
	"slack_token", "google_api_key", "google_oauth_token",
}

// RedactSecrets removes secret material from text before somebody reads it: a
// person in the web, a model, a ticket, a notice, a log. It is the one redactor
// for words. Private key blocks are removed whole (header, body and footer), so
// no line of the key survives. It replaces exactly what FindSecrets finds.
func RedactSecrets(text string) string { return redact(text, FindSecrets(text)) }

// RedactReceived is RedactSecrets for a text that is about to be stored in the
// place of the original. What is hidden there is lost, so it hides only the
// well-known forms; the rest is hidden by RedactSecrets when the text is shown.
func RedactReceived(text string) string { return redact(text, FindReceived(text)) }

// RedactValue is RedactSecrets for a value of a message or a record: a text, or
// texts in a list or a map. Any other value is returned as it is.
func RedactValue(v any) any {
	switch t := v.(type) {
	case string:
		return RedactSecrets(t)
	case []string:
		out := make([]string, len(t))
		for i, s := range t {
			out[i] = RedactSecrets(s)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = RedactValue(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = RedactValue(e)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(t))
		for k, s := range t {
			out[k] = RedactSecrets(s)
		}
		return out
	}
	return v
}

func redact(text string, spans []SecretSpan) string {
	if len(spans) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	pos := 0
	for _, s := range spans {
		b.WriteString(text[pos:s.Start])
		b.WriteString(RedactionPlaceholder)
		pos = s.End
	}
	b.WriteString(text[pos:])
	return b.String()
}

// FindSecrets reports the secret values in text without changing it, so a
// caller can replace each value with its own placeholder (the AI context
// masker). The spans are in order and do not overlap.
//
// Characters nobody sees (zero-width, bidi and other controls) do not hide a
// secret: senders and readers drop them, which would make it whole again. The
// text is searched as written and without them; the positions are always those
// of text, and a span includes the hidden characters inside the value.
func FindSecrets(text string) []SecretSpan { return findIn(text, true) }

// FindReceived is FindSecrets for RedactReceived.
func FindReceived(text string) []SecretSpan { return findIn(text, false) }

// findIn finds the secrets in text; quoted also looks for the values in code
// that the text quotes (codesecret.Values).
func findIn(text string, quoted bool) []SecretSpan {
	search := func(text string) ([]SecretSpan, bool) {
		out, mayHide := find(text)
		if quoted {
			for _, v := range codesecret.Values(text) {
				if strings.HasPrefix(text[v.Start:v.End], RedactionPlaceholder) {
					continue // hidden before; find knows what may stand behind it
				}
				out = append(out, SecretSpan{Start: v.Start, End: v.End, Kind: kindCredential})
			}
		}
		return out, mayHide
	}
	spans, mayHide := search(text)
	if mayHide && strings.ContainsFunc(text, isHidden) {
		seen, back := withoutHidden(text)
		unhidden, _ := search(seen)
		for _, s := range unhidden {
			spans = append(spans, SecretSpan{Start: back.position(s.Start), End: back.position(s.End-1) + 1, Kind: s.Kind})
		}
	}
	return outsidePlaceholders(text, joinSpans(notHiddenYet(text, spans)))
}

// evidencePlaceholder stands for a value that evidence or pentest text masking
// already hid (package evidence). A reader asks for the value by it, so it has
// to arrive whole.
var evidencePlaceholder = regexp.MustCompile(`«secret:[a-z_]{1,32}#[0-9]{1,4}»`) //nolint:gochecknoglobals // compiled once

// outsidePlaceholders cuts the placeholders out of the spans: what is written
// beside a placeholder is still hidden, the placeholder itself is not.
func outsidePlaceholders(text string, spans []SecretSpan) []SecretSpan {
	if len(spans) == 0 || !strings.Contains(text, "«secret:") {
		return spans
	}
	holes := evidencePlaceholder.FindAllStringIndex(text, -1)
	var out []SecretSpan
	for _, s := range spans {
		from, cut := s.Start, false
		// keep adds from..to, unless a cut left only punctuation there.
		keep := func(to int) {
			if from < to && (!cut || strings.ContainsFunc(text[from:to], isWordRune)) {
				out = append(out, SecretSpan{Start: from, End: to, Kind: s.Kind})
			}
		}
		for _, h := range holes {
			if h[1] <= from || h[0] >= s.End {
				continue
			}
			cut = true
			keep(h[0])
			from = h[1]
		}
		keep(s.End)
	}
	return out
}

// notHiddenYet leaves out the values that are the placeholder already, with
// nothing but closing marks behind it. Masked text holds no secret for a caller
// that counts them; a placeholder with more behind it still counts.
func notHiddenYet(text string, spans []SecretSpan) []SecretSpan {
	kept := spans[:0]
	for _, s := range spans {
		if strings.TrimRight(text[s.Start:s.End], "],;.:)}>\"'\\") != RedactionPlaceholder[:len(RedactionPlaceholder)-1] {
			kept = append(kept, s)
		}
	}
	return kept
}

// The kinds of a secret that more than one rule gives.
const (
	kindAuthorization = "authorization"
	kindCredential    = "credential"
	kindPrivateKey    = "private_key"
)

// keyStart is in front of every private key.
const keyStart = "-----BEGIN "

// pemBreak ends a line of a key, also where the key stands in a JSON string.
const pemBreak = `(?:\r?\n|(?:\\+r)?\\+n)`

// find searches text as it is written. mayHide reports whether text can hold a
// character nobody sees.
func find(text string) (out []SecretSpan, mayHide bool) {
	found, mayHide := secretFinder.find(text)
	return spansOf(text, found), mayHide
}

// spansOf returns the secrets in text; found are the matches of secretRules.
func spansOf(text string, found [][][]int) []SecretSpan {
	var out []SecretSpan
	add := func(matches [][]int, kind string) {
		for _, m := range matches {
			out = append(out, SecretSpan{Start: m[0], End: m[1], Kind: kind})
		}
	}
	if strings.Contains(text, keyStart) {
		add(pemBlockRE.FindAllStringIndex(text, -1), kindPrivateKey)
		// An open block is one without a footer: behind a footer it would take the
		// text that follows.
		blocks := len(out)
		add(pemOpenRE.FindAllStringIndex(text, -1), kindPrivateKey)
		out = append(out[:blocks:blocks], notStartingIn(out[blocks:], out[:blocks])...)
	}
	if found == nil {
		return append(out, findAssigned(text)...)
	}
	cookies, _ := readCookieHeaders(text, found[ruleCookie])
	out = append(out, cookies...)
	for _, m := range found[ruleBearer] {
		// "token_type: bearer" ends its line: the next one is another field.
		if !strings.Contains(text[m[2]:m[3]], "\n") || !nextLineRE.MatchString(text[m[4]:min(len(text), m[4]+128)]) {
			out = append(out, SecretSpan{Start: m[4], End: m[5], Kind: secretRules[ruleBearer].kind})
		}
	}
	// The cookie reader knows where the value of a cookie named "token" ends;
	// an assignment would take the ";" behind it too.
	out = append(out, notStartingIn(findAssigned(text), cookies)...)
	out = append(out, linkSecrets(text, found[ruleLink])...)
	for i := ruleShapes; i < len(secretRules); i++ {
		add(found[i], secretRules[i].kind)
	}
	return out
}

// findAssigned finds the values of names that name a secret, `name =` or
// `name:` in front of them. A quoted name (a JSON body: `"password": "x"`), one
// in a JSON text inside another (`\"password\": \"x\"`) and a query parameter
// (`access_token=x`) count too. It looks back from every ":" and "=", which are
// few, so ordinary text costs little.
func findAssigned(text string) []SecretSpan {
	r := newReading(text)
	out := r.findAssigned(text)
	if r.again > maxAgain {
		r = newReading(text)
		r.whole = true
		out = r.findAssigned(text)
	}
	return out
}

func (r *reading) findAssigned(text string) []SecretSpan {
	var out []SecretSpan
	for i := 0; i < len(text) && (r.whole || r.again <= maxAgain); i++ {
		if c := text[i]; c == ':' || c == '=' {
			out = append(out, assignedAt(text, i, r)...)
		}
	}
	return out
}

// assignedAt finds the values behind the ":" or "=" at pos when the name in
// front of it names a secret.
func assignedAt(text string, pos int, r *reading) []SecretSpan {
	if !secretNameEnds(text, nameBefore(text, pos)) {
		return nil
	}
	start := skipSpace(text, pos+1)
	rest := text[start:min(len(text), start+128)]
	if nextFieldRE.MatchString(rest) || strings.Contains(text[pos:start], "\n") && nextLineRE.MatchString(rest) {
		return nil // the value is empty
	}
	if holdsQuoted(text, start) {
		return r.list(text, start)
	}
	if s, e := assignedValue(text, start, &r.word); isAssigned(text[s:e]) {
		return []SecretSpan{{Start: s, End: e, Kind: kindCredential}}
	}
	return nil
}

// isAssigned reports whether the value beside the name of a secret is one.
func isAssigned(value string) bool { return longEnough(value) && !saysNoSecret(value) }

// longEnough reports whether value has minAssigned characters. It does not read
// a long value to its end.
func longEnough(value string) bool {
	return len(value) >= minAssigned*utf8.UTFMax || utf8.RuneCountInString(value) >= minAssigned
}

// assignedValue is the value that begins at start, text[from:to]. A quoted value
// reaches to the same quote on its line, spaces included; without a closing
// quote, or without quotes, it ends at the first space or quote.
func assignedValue(text string, start int, word *wordEnd) (from, to int) {
	if q, size := quoteAt(text, start); size > 0 {
		start += size
		end := closingQuote(text, start, lineEnd(text, start, min(len(text), start+maxQuoted)), q)
		if end >= 0 && longEnough(text[start:end]) {
			return start, end
		}
	}
	return start, word.from(start)
}

// maxAgain is how many lists and objects in a text may begin inside one that was
// read already. Each of them is read once more, up to maxQuoted, so a text full
// of open ones would be read many times over.
const maxAgain = 200

// reading is what findAssigned keeps while it reads one text.
type reading struct {
	word  wordEnd
	read  int  // up to here a list or object was read
	again int  // how many began before that
	whole bool // SECURITY: there were more than maxAgain; each is hidden unread
}

func newReading(text string) *reading { return &reading{word: wordEnd{text: text}} }

// list finds the values in the list or object at start. In a text with too many
// it hides maxQuoted bytes from there, and the word that ends behind them.
func (r *reading) list(text string, start int) []SecretSpan {
	if r.whole {
		return []SecretSpan{{Start: start, End: r.word.from(runeEnd(text, min(len(text), start+maxQuoted))), Kind: kindCredential}}
	}
	if start < r.read {
		if r.again++; r.again > maxAgain {
			return nil // findAssigned begins anew
		}
	}
	spans, end := findInside(text, start, &r.word)
	r.read = max(r.read, end)
	return spans
}

// wordEnd finds where a word of text ends. It keeps two answers, one near and one
// far: many names can stand in one long word or in front of it, and each would
// read it to its end.
type wordEnd struct {
	text string
	kept [2]struct{ start, end int } // no word ends between start and end
}

func (w *wordEnd) from(pos int) int {
	stop, end, next := len(w.text), len(w.text), -1
	for i, k := range w.kept {
		if k.start <= pos && pos < k.end {
			return k.end
		}
		if pos < k.start && k.start < stop { // read up to there at most
			stop, end, next = k.start, k.end, i
		}
	}
	if i := strings.IndexFunc(w.text[pos:stop], endsWord); i >= 0 {
		end, next = pos+i, -1
	}
	if next < 0 { // the farther one stays
		next = 0
		if w.kept[1].end < w.kept[0].end {
			next = 1
		}
	}
	w.kept[next].start, w.kept[next].end = pos, end
	return end
}

// nameBefore is the end of the name in front of the ":" or "=" at pos.
func nameBefore(text string, pos int) int {
	for pos > 0 && isSpaceByte(text[pos-1]) {
		pos--
	}
	if pos > 0 && (text[pos-1] == '"' || text[pos-1] == '\'') {
		pos--
	}
	if pos > 0 && text[pos-1] == '\\' {
		pos--
	}
	return pos
}

func isSpaceByte(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' && c != '\v' }

func skipSpace(text string, pos int) int {
	for pos < len(text) && isSpaceByte(text[pos]) {
		pos++
	}
	return pos
}

// holdsQuoted reports whether a list or object of JSON begins at pos: brackets
// and then a quote. Text in brackets is a word like any other.
func holdsQuoted(text string, pos int) bool {
	open := pos
	for pos < len(text) && pos < open+16 && (text[pos] == '[' || text[pos] == '{') {
		pos = skipSpace(text, pos+1)
	}
	_, size := quoteAt(text, pos)
	return pos > open && size > 0
}

// findInside finds the values in the list or object that begins at pos, under
// the name of a secret. The names in it stay, and so do the values that describe
// a field (schemaWords). It ends with its closing bracket, or after maxQuoted; end
// is that place.
func findInside(text string, pos int, word *wordEnd) (out []SecretSpan, end int) {
	var open []byte
	name := ""
	limit := min(len(text), pos+maxQuoted)
	add := func(from, to int) {
		if isAssigned(text[from:to]) && (len(open) == 0 || open[len(open)-1] == '[' || !schemaWords[name]) {
			out = append(out, SecretSpan{Start: from, End: to, Kind: kindCredential})
		}
	}
	for pos < limit {
		c := text[pos]
		switch {
		case c == '[' || c == '{':
			open = append(open, c)
			pos++
		case c == ']' || c == '}':
			open = open[:len(open)-1]
			pos++
			if len(open) == 0 {
				return out, pos
			}
		case isSpaceByte(c) || c == ',' || c == ':':
			pos++
		default:
			from := pos
			q, size := quoteAt(text, pos)
			if size == 0 { // a number, a word or a stray mark
				for pos++; pos < limit && !isSpaceByte(text[pos]) && strings.IndexByte(",[]{}\"'", text[pos]) < 0; pos++ {
				}
				pos = runeEnd(text, pos)
				if open[len(open)-1] == '{' && text[pos-1] == ':' { // a name without quotes
					name = text[from : pos-1]
					continue
				}
				add(from, pos)
				continue
			}
			from += size
			closing := closingQuote(text, from, limit, q)
			if closing < 0 { // cut: what is left of the value
				_, to := assignedValue(text, from, word)
				add(from, to)
				return out, limit
			}
			pos = closing + size
			if next := skipSpace(text, pos); open[len(open)-1] == '{' && next < len(text) && text[next] == ':' {
				name = text[from:closing]
				pos = next + 1
				continue
			}
			add(from, closing)
		}
	}
	return out, pos
}

// runeEnd is pos, or the end of the character pos lies in.
func runeEnd(text string, pos int) int {
	for pos < len(text) && !utf8.RuneStart(text[pos]) {
		pos++
	}
	return pos
}

func endsWord(r rune) bool {
	return r == '"' || r == '\'' || r == ' ' || r >= '\t' && r <= '\r' && r != '\v'
}

// notStartingIn returns the spans that do not start inside one of others. Both
// lists are in order.
func notStartingIn(spans, others []SecretSpan) []SecretSpan {
	kept := spans[:0]
	i := 0
	for _, s := range spans {
		for i < len(others) && others[i].End <= s.Start {
			i++
		}
		if i < len(others) && others[i].Start <= s.Start {
			continue
		}
		kept = append(kept, s)
	}
	return kept
}

// joinSpans sorts the spans and joins those that overlap. A joined span has
// the kind of the first one; a private key stays one.
func joinSpans(spans []SecretSpan) []SecretSpan {
	sort.SliceStable(spans, func(i, j int) bool { return spans[i].Start < spans[j].Start })
	var out []SecretSpan
	for _, s := range spans {
		last := len(out) - 1
		if last < 0 || s.Start >= out[last].End {
			out = append(out, s)
			continue
		}
		out[last].End = max(out[last].End, s.End)
		if s.Kind == kindPrivateKey {
			out[last].Kind = s.Kind
		}
	}
	return out
}

// maxCutWord is the longest word CutWhole steps back over.
const maxCutWord = 300

// CutWhole cuts text at most maxBytes long, and never through a secret or a
// word: a part of a secret has no shape left that FindSecrets knows, so nothing
// after the cut would remove it. Give it text well past maxBytes, or the secret
// at the cut is not seen whole.
func CutWhole(text string, maxBytes int) string {
	short := TruncateBytes(text, maxBytes)
	if len(short) == len(text) || len(short) == 0 {
		return short
	}
	cut, spans := len(short), FindSecrets(text)
	// A word's start can lie in a secret (a key block holds spaces), and a secret's
	// start in a word. The cut only goes down, so this ends.
	for last := -1; cut != last; {
		last = cut
		for _, sp := range spans {
			if sp.Start < cut && cut < sp.End {
				cut = sp.Start
			}
		}
		cut = wordStart(text, cut)
	}
	return text[:cut]
}

// wordStart is the start of the word that text[:cut] would cut, or cut itself when
// it cuts none, or one longer than maxCutWord.
func wordStart(text string, cut int) int {
	if next, _ := utf8.DecodeRuneInString(text[cut:]); unicode.IsSpace(next) {
		return cut
	}
	at := cut
	for at > 0 && cut-at < maxCutWord {
		r, size := utf8.DecodeLastRuneInString(text[:at])
		if unicode.IsSpace(r) {
			return at
		}
		at -= size
	}
	if at == 0 {
		return 0 // the whole text is a part of one word
	}
	return cut
}
