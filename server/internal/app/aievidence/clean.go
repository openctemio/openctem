package aievidence

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

// What stands in place of something that was taken out.
const (
	loginMark  = "[removed: login data]"
	secretMark = "[removed: secret value]"
	codeMark   = "[removed: long code]"
	cutMark    = "[cut]"
	// tokenMark begins the mark of a signed token; markOfToken writes the rest.
	tokenMark = "[removed: token"
	// expiryUnknown stands in it until dated is asked.
	expiryUnknown = "expiry not known"
)

// edit replaces text[start:end] by mark.
type edit struct {
	start, end int
	mark       string
	// expiry is when a token ends, in Unix seconds; 0: not known. It is never
	// written: dated says only on which side of the recording it lies.
	expiry int64
	// guess: taken from a sentence ("the password is wrong"). What stands there
	// may be any word, so it is not searched for elsewhere.
	guess bool
}

// dated completes the marks of tokens for a text recorded at that time. The time
// of the question would make a token look expired that the server took.
func dated(edits []edit, recorded time.Time) []edit {
	out := slices.Clone(edits)
	for i, e := range out {
		if e.expiry == 0 || recorded.IsZero() {
			continue
		}
		state := "valid when recorded"
		if e.expiry <= recorded.Unix() {
			state = "expired when recorded"
		}
		out[i].mark = strings.Replace(e.mark, expiryUnknown, state, 1)
	}
	return out
}

// cleaned is a text after its edits.
type cleaned struct {
	text string
	// at and end are where the matched text sits now; at is -1 without one.
	at, end int
	// gone: an edit touched the matched text.
	gone bool
}

// apply makes the edits. Overlapping ones become one, and login data wins.
func apply(s string, edits []edit, at, end int) cleaned {
	edits = slices.Clone(edits)
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].start < edits[j].start })
	merged := edits[:0]
	for _, e := range edits {
		if e.end <= e.start {
			continue
		}
		if n := len(merged); n > 0 && e.start < merged[n-1].end {
			last := &merged[n-1]
			last.end = max(last.end, e.end)
			if rank(e.mark) > rank(last.mark) {
				last.mark = e.mark
			}
			continue
		}
		merged = append(merged, e)
	}
	out := cleaned{at: -1, end: -1}
	moved := func(p int) int {
		to := p
		for _, e := range merged {
			if e.end <= p {
				to += len(e.mark) - (e.end - e.start)
			}
		}
		return to
	}
	var b strings.Builder
	pos := 0
	for _, e := range merged {
		b.WriteString(s[pos:e.start])
		b.WriteString(e.mark)
		pos = e.end
		if at >= 0 && e.start < end && at < e.end {
			if !out.gone {
				out.at = moved(min(at, e.start))
				out.end = out.at
			}
			out.gone = true
		}
	}
	b.WriteString(s[pos:])
	out.text = b.String()
	if at >= 0 && !out.gone {
		out.at, out.end = moved(at), moved(end)
	}
	return out
}

func rank(mark string) int {
	if strings.HasPrefix(mark, tokenMark) {
		return 4 // it says the most, and removes the same
	}
	switch mark {
	case loginMark:
		return 3
	case secretMark:
		return 2
	}
	return 1
}

// Names of login data. A name is compared without case and punctuation.
var (
	loginParts = []string{
		"passw", "passwd", "pwd", "passphrase", "passcode", "secret", //nolint:goconst // a list of words
		"token", "apikey", "accesskey", "privatekey", //nolint:goconst // a list of words
		"credential", "session", "sessid", "signature", "cookie", "csrf", "xsrf", "authorization", "authkey", "samlre",
		"assertion", "bearer", //nolint:goconst // a list of words
	}
	loginWords = map[string]bool{
		"pass": true, "pw": true, "pin": true, "otp": true, "totp": true, "mfa": true, "sid": true, "sig": true, //nolint:goconst // a list of words
		"auth": true, "jwt": true, "passkey": true,
	}
	// A name with such an end is about login data and holds none.
	harmlessEnds = []string{"endpoint", "type", "expiresin", "timeout", "length", "lifetime", "enabled", "required", "policy", "count", "supported",
		"algorithm", "alg", "authtime", "allowcredentials"}
	// passwordParts are the names that make a request a sign-in.
	passwordParts = []string{"passw", "passwd", "pwd", "passphrase", "passcode", "clientsecret", "otpcode", "mfacode"}
	passwordWords = map[string]bool{"pass": true, "pw": true, "pin": true, "otp": true, "totp": true}
	// weakNames hold login data only when the value looks like a code.
	weakNames = map[string]bool{"code": true, "key": true, "state": true, "nonce": true, "ticket": true, "hash": true}
	loginPath = map[string]bool{
		"login": true, "logon": true, "signin": true, "signon": true, "auth": true, "oauth": true, "oauth2": true,
		"authorize": true, "authenticate": true, "authentication": true, "token": true, "tokens": true, "sso": true,
		"saml": true, "password": true, "passwords": true, "passwd": true, "otp": true, "totp": true, "mfa": true, //nolint:goconst // a list of words
		"2fa": true, "twofactor": true, "session": true, "sessions": true, "credentials": true, "register": true,
		"signup": true, "jsecuritycheck": true,
	}
	resetPath = map[string]bool{
		"reset": true, "resetpassword": true, "passwordreset": true, "activate": true, "activation": true, "magic": true,
		"invite": true, "invitation": true, "verify": true, "confirm": true, "token": true, "unsubscribe": true,
	}
)

func squash(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		}
		return -1
	}, name)
}

func words(name string) []string {
	return strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
}

func named(name string, parts []string, exact map[string]bool) bool {
	n := squash(name)
	for _, p := range parts {
		if strings.Contains(n, p) {
			return true
		}
	}
	return exact[n] || slices.ContainsFunc(words(name), func(w string) bool { return exact[w] })
}

func loginName(name string) bool {
	if !named(name, loginParts, loginWords) {
		return false
	}
	n := squash(name)
	return !slices.ContainsFunc(harmlessEnds, func(end string) bool { return strings.HasSuffix(n, end) })
}

func passwordName(name string) bool {
	return loginName(name) && named(name, passwordParts, passwordWords)
}

var digits = regexp.MustCompile(`^\d{6,8}$`)

// codeValue: a value that looks like a login code rather than a word.
func codeValue(v string) bool {
	return digits.MatchString(v) || len(v) >= 16 && !strings.ContainsAny(v, " \t\n") && strings.ContainsAny(v, "0123456789")
}

var (
	// signedRE is a signed token (JWS), also one without a signature.
	signedRE      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,}(?:\.[A-Za-z0-9_-]*)?`)
	placeholderRE = regexp.MustCompile(`«secret:([a-z_]{1,32})#[0-9]{1,4}»`)
	// lineRE is "Name: value" on a line of its own, as headers are printed.
	lineRE = regexp.MustCompile(`(?m)^[ \t>*<|+-]*([A-Za-z][A-Za-z0-9_-]{1,63})[ \t]*:[ \t]*(\S.*)$`)
	pairRE = regexp.MustCompile(`([A-Za-z0-9_.\-\[\]%]{1,64})[ \t]*[:=][ \t]*("[^"\n]*"|'[^'\n]*'|[^\s&;,<>"']+)`)
	// quotedRE is a quoted name with its value, also inside an escaped text.
	quotedRE  = regexp.MustCompile(`\\*["']([A-Za-z0-9_.\- ]{1,64})\\*["']\s*(?::|=>|=)\s*(\\*"(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?|[^\s,}\])]+)`)
	spokenRE  = regexp.MustCompile(`(?i)\b(?:password|passwd|passcode|passphrase)\s+(?:is|was|of|=|:|"|')\s*(\S+)`)
	spoken2RE = regexp.MustCompile(`(?i)(?:mật khẩu|mat khau|contraseña|mot de passe|passwort)\s*(?:là|es|est|ist|:|=)?\s*(\S+)`)
	schemeRE  = regexp.MustCompile(`(?i)\b(?:bearer|basic|negotiate|ntlm|digest)\s+([A-Za-z0-9._~+/=-]{8,})`)
	urlRE     = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s"'<>]+`)
	tagRE     = regexp.MustCompile(`(?is)<(?:input|meta|textarea|option|button)\b[^>]{0,1000}>`)
	tagNameRE = regexp.MustCompile(`(?i)\b(?:name|id|property|type)\s*=\s*("[^"]*"|'[^']*'|[^\s>"']+)`)
	tagTextRE = regexp.MustCompile(`(?i)\b(?:value|content)\s*=\s*("[^"]*"|'[^']*'|[^\s>"']+)`)
	elementRE = regexp.MustCompile(`(?s)<([A-Za-z][\w:.-]{0,63})(?:\s[^>]{0,500})?>([^<]{1,1000})</`)
	curlRE    = regexp.MustCompile(`(?:^|\s)(?:-u|--user|-U|--proxy-user|-b|--cookie|--oauth2-bearer|--pass)(?:\s+|=)("[^"]*"|'[^']*'|\S+)`)
	runRE     = regexp.MustCompile(`[A-Za-z0-9_+=-]{32,}`)
	base64RE  = regexp.MustCompile(`[A-Za-z0-9+/]{80,}={0,2}`)
)

// textEdits finds login data, secrets and long codes in any text. Names stay.
func textEdits(s string) []edit { return append(storedCuts(s), textEditsAt(s, 0)...) }

// storeCut is what the platform writes where it cut a text to store it.
const storeCut = "…[truncated]"

// maxStoredWord is how much of one word storedCuts takes out.
const maxStoredWord = 4096

var keyEndRE = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)

// storedCuts takes out the word on each side where a stored text was cut: a part
// of a token has no shape left by which the rules below know it.
func storedCuts(s string) []edit {
	var out []edit
	if rest, ok := strings.CutPrefix(s, storeCut); ok {
		word := strings.TrimLeftFunc(rest, unicode.IsSpace)
		if n := strings.IndexFunc(word, unicode.IsSpace); n >= 0 {
			word = word[n:]
		} else {
			word = ""
		}
		end := runeBack(rest, min(len(rest)-len(word), maxStoredWord))
		out = append(out, edit{start: len(storeCut), end: len(storeCut) + end, mark: "\n" + cutMark})
		// The lines of a private key without its beginning.
		if m := keyEndRE.FindStringIndex(rest); len(m) > 0 && !strings.Contains(rest[:m[0]], "-----BEGIN ") {
			out = append(out, edit{start: len(storeCut), end: len(storeCut) + m[1], mark: secretMark})
		}
	}
	if rest, ok := strings.CutSuffix(s, storeCut); ok {
		word := strings.TrimRightFunc(rest, unicode.IsSpace)
		start := runeBack(rest, max(strings.LastIndexFunc(word, unicode.IsSpace)+1, len(rest)-maxStoredWord))
		out = append(out, edit{start: start, end: len(rest), mark: cutMark + "\n"})
	}
	return out
}

// maxDecode bounds how often a value is decoded and looked at again.
const maxDecode = 3

func textEditsAt(s string, depth int) []edit {
	var out []edit
	group := func(re *regexp.Regexp, n int, mark string, ok func(m []int) bool) {
		for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
			if m[2*n] >= 0 && (ok == nil || ok(m)) {
				out = append(out, edit{start: m[2*n], end: m[2*n+1], mark: mark})
			}
		}
	}
	for _, m := range placeholderRE.FindAllStringSubmatchIndex(s, -1) {
		mark := secretMark
		switch s[m[2]:m[3]] {
		case "authorization", "cookie", "password", "token", "redacted", "secret":
			mark = loginMark
		}
		out = append(out, edit{start: m[0], end: m[1], mark: mark})
	}
	headers, done := headerLines(s)
	out = append(out, headers...)
	handled := func(from, to int) bool {
		return slices.ContainsFunc(done, func(v [2]int) bool { return v[0] <= from && to <= v[1] })
	}
	// A value can hold the next pair ("next=/a?token=b"), so the search goes on
	// at the beginning of the value.
	inside := func(re *regexp.Regexp, visit func(m []int)) {
		for from := 0; from < len(s); {
			m := re.FindStringSubmatchIndex(s[from:])
			if m == nil {
				return
			}
			for i := range m {
				m[i] += from
			}
			visit(m)
			from = m[4]
		}
	}
	inside(pairRE, func(m []int) {
		name, value := s[m[2]:m[3]], s[m[4]:m[5]]
		if strings.HasSuffix(strings.ToLower(name), "_set-cookie") {
			return // lineRE keeps its flags
		}
		if handled(m[4], m[5]) || isFlag(strings.Trim(value, `"'`)) {
			return
		}
		if loginName(name) || loginName(unpercent(name)) || hidesLogin(value, depth) {
			end := m[5]
			if n := nextParamRE.FindStringIndex(value); n != nil && inQuery(s[:m[4]]) {
				end = m[4] + n[0]
			}
			out = append(out, edit{start: m[4], end: end, mark: loginMark})
		}
	})
	inside(quotedRE, func(m []int) {
		if loginName(s[m[2]:m[3]]) && !isFlag(s[m[4]:m[5]]) {
			out = append(out, edit{start: m[4], end: m[5], mark: loginMark})
		}
	})
	spoken := len(out)
	group(spokenRE, 1, loginMark, func(m []int) bool {
		return !strings.HasSuffix(s[:m[0]], "/etc/") // "/etc/passwd was found"
	})
	group(spoken2RE, 1, loginMark, nil)
	for i := range out[spoken:] {
		out[spoken+i].guess = true
	}
	group(schemeRE, 1, loginMark, func(m []int) bool { return random(s[m[2]:m[3]]) })
	for _, m := range urlRE.FindAllStringIndex(s, -1) {
		out = append(out, urlEdits(s[m[0]:m[1]], m[0], depth)...)
	}
	out = append(out, tagEdits(s)...)
	group(elementRE, 2, loginMark, func(m []int) bool { return loginName(s[m[2]:m[3]]) })
	if strings.Contains(s, "curl") {
		group(curlRE, 1, loginMark, nil)
	}
	for _, sp := range secretSpans(s) {
		if handled(sp.Start, sp.End) {
			continue
		}
		out = append(out, edit{start: sp.Start, end: sp.End, mark: secretMark})
	}
	out = append(out, signedEdits(s, 0)...)
	out = append(out, codeEdits(s)...)
	group(base64RE, 0, codeMark, func(m []int) bool {
		v := s[m[0]:m[1]]
		return mixed(v) && strings.Count(v, "/")*16 <= len(v)
	})
	return out
}

// codeEdits takes out long codes.
func codeEdits(s string) []edit {
	var out []edit
	for _, m := range runRE.FindAllStringIndex(s, -1) {
		run := s[m[0]:m[1]]
		if !mixed(run) {
			continue
		}
		from := m[0]
		if n := runNameRE.FindString(run); n != "" && !mixed(n) && strings.Trim(run[len(n):], "=") != "" {
			from += len(n) // "name=code": the name stays
		}
		out = append(out, edit{start: from, end: m[1], mark: codeMark})
	}
	return out
}

// headerLines takes login data out of header lines. done are the values it has
// dealt with: everything but the scheme and the known flags is out, which the
// other rules would take too.
func headerLines(s string) (out []edit, done [][2]int) {
	for _, m := range lineRE.FindAllStringSubmatchIndex(s, -1) {
		name := s[m[2]:m[3]]
		if !loginName(name) {
			continue
		}
		done = append(done, [2]int{m[4], m[5]})
		out = append(out, headerEdits(name, s[m[4]:m[5]], m[4])...)
		if end := folded(s, m[5]); end > m[5] {
			out = append(out, edit{start: m[5] + 1, end: end, mark: loginMark})
		}
	}
	return out, done
}

// tagEdits takes out the values of page elements whose name says login data.
func tagEdits(s string) []edit {
	var out []edit
	for _, m := range tagRE.FindAllStringIndex(s, -1) {
		tag := s[m[0]:m[1]]
		if !slices.ContainsFunc(tagNameRE.FindAllStringSubmatch(tag, -1), func(n []string) bool { return loginName(n[1]) }) {
			continue
		}
		for _, v := range tagTextRE.FindAllStringSubmatchIndex(tag, -1) {
			out = append(out, edit{start: m[0] + v[2], end: m[0] + v[3], mark: loginMark})
		}
	}
	return out
}

var (
	runNameRE   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,39}=`)
	nextParamRE = regexp.MustCompile(`[&#][A-Za-z0-9_.\-\[\]%]{1,64}=`)
)

// secretSpans are the secrets the shared search finds. That search takes the
// value of a parameter up to the next space; in an address it ends at the next
// parameter, and what follows is searched on its own.
func secretSpans(s string) []safetext.SecretSpan {
	var out []safetext.SecretSpan
	for from := 0; from < len(s); {
		next := len(s)
		for _, sp := range safetext.FindSecrets(s[from:]) {
			sp.Start, sp.End = sp.Start+from, sp.End+from
			if sp.Kind == "credential" && inQuery(s[:sp.Start]) {
				if m := nextParamRE.FindStringIndex(s[sp.Start:sp.End]); m != nil {
					sp.End = sp.Start + m[0]
					next = min(next, sp.End)
				}
			}
			out = append(out, sp)
		}
		from = next
	}
	return out
}

// inQuery: the text ends inside the parameters of an address.
func inQuery(before string) bool {
	word := before[strings.LastIndexAny(before, " \t\r\n\"'<>")+1:]
	return strings.ContainsAny(word, "?#")
}

// folded is where a header value that goes on in the next lines ends.
func folded(s string, end int) int {
	for end < len(s) {
		next := s[end+1:]
		if i := strings.IndexByte(next, '\n'); i >= 0 {
			next = next[:i]
		}
		if next == "" || next[0] != ' ' && next[0] != '\t' || lineRE.MatchString(next) {
			return end
		}
		end += 1 + len(next)
	}
	return end
}

// isFlag: a switch is no login data, whatever its name.
func isFlag(v string) bool {
	switch strings.ToLower(v) {
	case "true", "false", "null", "none", "on", "off", "yes", "no", "0", "1": //nolint:goconst // words of a switch
		return true
	}
	return false
}

// What a mark may say about a token: names of the standard, never a text of it.
var (
	tokenAlgs = map[string]bool{"HS256": true, "HS384": true, "HS512": true, "RS256": true, "RS384": true, "RS512": true,
		"ES256": true, "ES384": true, "ES512": true, "PS256": true, "PS384": true, "PS512": true, "EDDSA": true, "NONE": true}
	tokenClaims = []string{"aud", "exp", "iat", "iss", "jti", "nbf", "scope", "sub"}
)

func signedEdits(s string, base int) []edit {
	found := signedRE.FindAllStringIndex(s, -1)
	out := make([]edit, 0, len(found))
	for _, m := range found {
		mark, expiry := markOfToken(s[m[0]:m[1]])
		out = append(out, edit{start: base + m[0], end: base + m[1], mark: mark, expiry: expiry})
	}
	return out
}

// markOfToken says what a check of tokens is about: the algorithm, which
// standard claims there are, whether it is signed and whether it ends. A token
// whose claims cannot be read counts as one with an expiry that is not known.
func markOfToken(token string) (mark string, expiry int64) {
	part := strings.Split(token, ".")
	read := func(i int) map[string]json.RawMessage {
		var m map[string]json.RawMessage
		if raw, err := base64.RawURLEncoding.DecodeString(part[i]); err == nil {
			_ = json.Unmarshal(raw, &m)
		}
		return m
	}
	var alg string
	_ = json.Unmarshal(read(0)["alg"], &alg)
	switch up := strings.ToUpper(alg); {
	case up == "NONE":
		alg = "none"
	case !tokenAlgs[up]:
		alg = "not known"
	}
	mark = tokenMark + ", alg " + alg
	claims := read(1)
	var names []string
	for _, c := range tokenClaims {
		if _, ok := claims[c]; ok {
			names = append(names, c)
		}
	}
	if len(names) > 0 {
		mark += ", claims " + strings.Join(names, " ")
	}
	if more := len(claims) - len(names); more > 0 {
		mark += " and " + strconv.Itoa(more) + " more"
	}
	if len(part) < 3 || part[2] == "" {
		mark += ", no signature"
	}
	if raw, ok := claims["exp"]; !ok && claims != nil {
		mark += ", no expiry"
	} else {
		mark += ", " + expiryUnknown
		var at float64
		if json.Unmarshal(raw, &at) == nil && at >= 1 && at < 1<<53 {
			expiry = int64(at)
		}
	}
	return mark + "]", expiry
}

// schemeOf is the length of a known sign-in scheme and the space after it.
func schemeOf(value string) int {
	scheme, _, ok := strings.Cut(value, " ")
	if !ok {
		return 0
	}
	switch strings.ToLower(scheme) {
	case "basic", "bearer", "digest", "negotiate", "ntlm":
		return len(scheme) + 1
	}
	return 0
}

func mixed(v string) bool {
	var lower, upper, digit bool
	for _, r := range v {
		lower = lower || r >= 'a' && r <= 'z'
		upper = upper || r >= 'A' && r <= 'Z'
		digit = digit || r >= '0' && r <= '9'
	}
	return lower && upper && digit
}

// random tells "Basic YWRtaW4=" from "Basic authentication".
func random(v string) bool {
	return strings.ContainsAny(v, "0123456789=") || strings.ToLower(v[1:]) != v[1:]
}

// holdsLogin reports login data or a secret; a long code alone is neither.
func holdsLogin(s string, depth int) bool {
	return slices.ContainsFunc(textEditsAt(s, depth), func(e edit) bool { return e.mark != codeMark })
}

// hidesLogin looks into an encoded value.
func hidesLogin(v string, depth int) bool {
	if depth >= maxDecode || !strings.Contains(v, "%") {
		return false
	}
	plain := unpercent(v)
	return plain != v && holdsLogin(plain, depth+1)
}

// cookieNameRE is a plain name; hexRunRE a code in it, which goes with the value.
var (
	cookieNameRE = regexp.MustCompile(`^\s*[A-Za-z0-9_.\-]{1,64}=`)
	hexRunRE     = regexp.MustCompile(`[0-9A-Fa-f]{16,}`)
)

// headerEdits is for a header whose name says login data. A sign-in keeps its
// scheme and a cookie that is set its name and flags: checks are about them.
func headerEdits(name, value string, base int) []edit {
	if !strings.EqualFold(name, "set-cookie") {
		from := 0
		if strings.HasSuffix(strings.ToLower(name), "authorization") {
			from = schemeOf(value)
		}
		return append(signedEdits(value, base), edit{start: base + from, end: base + len(value), mark: loginMark})
	}
	out := signedEdits(value, base)
	pos := 0
	for i, part := range strings.SplitAfter(value, ";") {
		body := strings.TrimRight(part, "; \t\n")
		lead := len(body) - len(strings.TrimLeft(body, " \t\n"))
		flag := strings.ToLower(strings.TrimSpace(body))
		switch flag {
		case "secure", "httponly", "partitioned", "samesite=lax", "samesite=strict", "samesite=none", "path=/", "":
			if i > 0 {
				pos += len(part)
				continue
			}
		}
		if n := cookieNameRE.FindString(body); i == 0 && !hexRunRE.MatchString(n) {
			lead = max(lead, len(n))
		}
		if lead < len(body) {
			out = append(out, edit{start: base + pos + lead, end: base + pos + len(body), mark: loginMark})
		}
		pos += len(part)
	}
	return out
}

// urlEdits takes the sign-in, the login parameters and one-time links out of
// an address. u may also be a path.
func urlEdits(u string, base, depth int) []edit {
	var out []edit
	rest := 0
	if i := strings.Index(u, "://"); i >= 0 {
		rest = i + 3
		stop := len(u)
		if j := strings.IndexAny(u[rest:], "/?#"); j >= 0 {
			stop = rest + j
		}
		if at := strings.LastIndex(u[rest:stop], "@"); at >= 0 {
			out = append(out, edit{start: base + rest, end: base + rest + at, mark: loginMark})
		}
		rest = stop
	}
	path := len(u)
	if i := strings.IndexAny(u[rest:], "?#"); i >= 0 {
		path = rest + i
	}
	pos, before := rest, ""
	for _, seg := range strings.SplitAfter(u[rest:path], "/") {
		name := strings.TrimSuffix(seg, "/")
		if resetPath[squash(before)] && len(name) >= 8 && strings.ContainsAny(name, "0123456789") {
			out = append(out, edit{start: base + pos, end: base + pos + len(name), mark: loginMark})
		}
		before = name
		pos += len(seg)
	}
	if path < len(u) {
		out = append(out, paramEdits(u[path+1:], base+path+1, depth)...)
	}
	return out
}

// paramEdits is for "a=b&c=d", also with "#", "?" or ";" between.
func paramEdits(s string, base, depth int) []edit {
	var out []edit
	pos := 0
	for pos <= len(s) {
		end := len(s)
		if i := strings.IndexAny(s[pos:], "&;?#"); i >= 0 {
			end = pos + i
		}
		if eq := strings.IndexByte(s[pos:end], '='); eq >= 0 {
			name, value := unpercent(s[pos:pos+eq]), s[pos+eq+1:end]
			if loginName(name) || weakNames[squash(name)] && codeValue(value) || hidesLogin(value, depth) {
				out = append(out, edit{start: base + pos + eq + 1, end: base + end, mark: loginMark})
			}
		}
		pos = end + 1
	}
	return out
}

// unpercent decodes what it can and never fails.
func unpercent(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var escapeRE = regexp.MustCompile(`\\(?:u00|x)([0-9A-Fa-f]{2})`)

func unescape(s string) string {
	return escapeRE.ReplaceAllStringFunc(s, func(m string) string {
		n, err := strconv.ParseUint(m[len(m)-2:], 16, 8)
		if err != nil {
			return m
		}
		return string(rune(n))
	})
}

func countLogin(s string) int {
	n := 0
	for _, e := range textEdits(s) {
		if e.mark != codeMark {
			n++
		}
	}
	return n
}

// encoded reports a text that shows more login data once it is decoded: the
// places could not be found in the text as it stands.
func encoded(s string) bool {
	found := -1
	for _, plain := range []string{html.UnescapeString(s), unpercent(s), unescape(s), norm.NFKC.String(s)} {
		if plain == s {
			continue
		}
		if found < 0 {
			found = countLogin(s)
		}
		if countLogin(plain) > found {
			return true
		}
	}
	return false
}

// unreadable reports binary, packed or encoded content.
func unreadable(s string) bool {
	broken := 0
	for _, r := range s {
		if r < ' ' && r != '\n' && r != '\r' && r != '\t' || r == 0x7f {
			return true
		}
		if r == utf8.RuneError {
			broken++
		}
	}
	return broken*100 > len(s) || len(s) > 256 && !strings.ContainsAny(strings.TrimSpace(s), " <{&")
}

// maxJSONDepth bounds how deep JSON is read.
const maxJSONDepth = 100

// jsonEdits reads JSON (one value or several) and returns the places of login
// data in it. ok is false when it does not parse to its end.
func jsonEdits(s string) (out []edit, ok bool) {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	// The decoder says io.EOF for an object without its end too.
	open := func(err error) error {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	var value func(name string, login bool, depth int) error
	value = func(name string, login bool, depth int) error {
		if depth > maxJSONDepth {
			return errors.New("too deep")
		}
		start := int(dec.InputOffset())
		tok, err := dec.Token()
		if err != nil && depth == 0 {
			return err
		}
		if err != nil {
			return open(err)
		}
		if d, isDelim := tok.(json.Delim); isDelim {
			for dec.More() {
				inner, innerLogin := name, login
				if d == '{' {
					key, err := dec.Token()
					if err != nil {
						return open(err)
					}
					inner, _ = key.(string)
					innerLogin = login || loginName(inner)
				}
				if err := value(inner, innerLogin, depth+1); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return open(err)
		}
		end := int(dec.InputOffset())
		for start < end && strings.IndexByte(" \t\r\n,:", s[start]) >= 0 {
			start++
		}
		text := ""
		switch v := tok.(type) {
		case string:
			text = v
			start, end = start+1, end-1
		case json.Number:
			text = v.String()
		default:
			return nil // true, false and null hold nothing
		}
		plain := html.UnescapeString(unpercent(text))
		if login || weakNames[squash(name)] && codeValue(text) || (plain != text || text != s[start:end]) && holdsLogin(plain, 1) {
			out = append(out, edit{start: start, end: end, mark: loginMark})
		}
		return nil
	}
	for {
		if err := value("", false, 0); err != nil {
			return out, errors.Is(err, io.EOF)
		}
	}
}

// bodyEdits returns the edits of a request or response body, or why the body
// cannot be cleaned. body has gone through safetext.CleanForModel.
func bodyEdits(body, contentType string) ([]edit, Reason) {
	media, _, _ := strings.Cut(strings.ToLower(contentType), ";")
	media = strings.TrimSpace(media)
	if !knownMedia(media) {
		return nil, ReasonUnsafe
	}
	trimmed := strings.TrimSpace(body)
	page := strings.Contains(media, "html") || strings.Contains(media, "xml") || strings.Contains(media, "javascript")
	if strings.Contains(media, "json") || !page && (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[{") || strings.HasPrefix(trimmed, `["`)) {
		edits, ok := jsonEdits(body)
		if !ok {
			return nil, ReasonUnsafe
		}
		return append(edits, textEdits(body)...), ""
	}
	if strings.Contains(media, "x-www-form-urlencoded") || media == "" && !strings.ContainsAny(trimmed, " \n<") {
		return append(paramEdits(body, 0, 0), textEdits(body)...), ""
	}
	if encoded(body) {
		return nil, ReasonUnsafe
	}
	return textEdits(body), ""
}

func knownMedia(m string) bool {
	return m == "" || strings.HasPrefix(m, "text/") || strings.Contains(m, "json") || strings.Contains(m, "xml") ||
		strings.Contains(m, "javascript") || m == "application/x-www-form-urlencoded"
}

// cut keeps at most room bytes: around the matched text when there is one,
// else the beginning, and with tail also the end.
func cutText(c cleaned, room int, tail bool) (string, bool) {
	s := c.text
	if len(s) <= room {
		return s, false
	}
	room = max(room-2*len(cutMark)-2, 0)
	if c.at < 0 && tail {
		a, b := edgeBack(s, room*2/3, 0), edgeOn(s, len(s)-room/3)
		return s[:a] + "\n" + cutMark + "\n" + s[b:], true
	}
	start, end := 0, room
	if c.at > room/3 {
		start = c.at - room/3
		if c.end-start > room { // a long match: its beginning counts most
			start = max(c.at-room/10, 0)
		}
		start = edgeOn(s, start)
		if start > c.at {
			start = runeBack(s, c.at)
		}
		end = start + room
	}
	if end >= len(s) {
		return cutMark + "\n" + s[start:], true
	}
	end = edgeBack(s, end, start)
	out := s[start:end] + "\n" + cutMark
	if start > 0 {
		out = cutMark + "\n" + out
	}
	return out, true
}

// inWord: a cut beside such a byte could leave half a name.
func inWord(b byte) bool {
	return b >= utf8.RuneSelf || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("._@:-", b) >= 0
}

// maxWord is the longest run looked through for an edge.
const maxWord = 300

func edgeBack(s string, p, low int) int {
	q := p
	for q > low && p-q < maxWord && inWord(s[q-1]) && q < len(s) && inWord(s[q]) {
		q--
	}
	if q > low && p-q < maxWord {
		return q
	}
	return max(runeBack(s, p), low)
}

func edgeOn(s string, p int) int {
	q := p
	for q > 0 && q < len(s) && q-p < maxWord && inWord(s[q-1]) && inWord(s[q]) {
		q++
	}
	if q-p < maxWord {
		return q
	}
	return runeBack(s, p)
}

func runeBack(s string, p int) int {
	for p > 0 && p < len(s) && !utf8.RuneStart(s[p]) {
		p--
	}
	return p
}
