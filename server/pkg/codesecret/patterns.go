//nolint:goconst // tables of words
package codesecret

import (
	"regexp"
	"strings"
)

// textForm is a form with a grammar of its own: a command, a statement, a
// connection string. The groups of re named v are values, n the name the form
// needs to be one of a credential.
type textForm struct {
	hint []string // lower-case words of which one must be there
	re   *regexp.Regexp
}

const quotedOrWord = "(?:'(?P<v>[^'\\n]+)'|\"(?P<v>[^\"\\n]+)\"|(?P<v>[^\\s\"'`;|&()<>]+))"

var textForms = []textForm{
	// app:x@tcp(db:3306)/shop
	{[]string{"@"}, regexp.MustCompile("(?:^|[\\s\"'`=(,/])(?P<u>[A-Za-z0-9_.%\\-]+):(?P<v>[^\\s:@/\"'`]+)@(?:(?:tcp|udp|unix)\\(|[A-Za-z0-9][A-Za-z0-9.\\-]*(?::[0-9]{2,5}\\b|/))")},
	// ${db.password:x}, ${DB_PASSWORD:-x}
	{[]string{"${"}, regexp.MustCompile(`\$\{(?P<n>[A-Za-z0-9_.\-]+?)(?::[-=]?|-)(?P<v>[^{}$?+:\-=][^{}]*)\}`)},
	// SQL
	{[]string{"identified"}, regexp.MustCompile(`(?i)\bidentified\s+(?:with\s+\S+\s+)?(?:by|as)\s+(?:password\s+|values\s+)?\\?(?:'(?P<v>[^'\n]+?)\\?'|"(?P<v>[^"\n]+?)\\?")`)},
	// Commands
	{[]string{"mysql", "mariadb"}, regexp.MustCompile("\\b(?:mysql(?:dump|admin|import|check)?|mariadb(?:-dump|-admin)?)\\b[^\\n|;&]*?\\s-p" + quotedOrWord)},
	{[]string{"sshpass"}, regexp.MustCompile("\\bsshpass\\s+(?:-v\\s+)?-p\\s*" + quotedOrWord)},
	{[]string{"curl", "wget"}, regexp.MustCompile("\\b(?:curl|wget)\\b[^\\n|;]*?\\s(?:-u|--user|--proxy-user|-U)[\\s=]*(?:'[^'\\s:]+:(?P<v>[^'\\n]+)'|\"[^\"\\s:]+:(?P<v>[^\"\\n]+)\"|[^\\s\"':]+:(?P<v>[^\\s\"'`;|&]+))")},
	{[]string{"redis-cli"}, regexp.MustCompile("\\bredis-cli\\b[^\\n|;&]*?\\s-a\\s*" + quotedOrWord)},
	{[]string{"docker login", "helm registry login", "podman login"}, regexp.MustCompile("\\b(?:docker|podman|registry)\\s+login\\b[^\\n|;&]*?\\s-p[\\s=]*" + quotedOrWord)},
	{[]string{"convertto-securestring"}, regexp.MustCompile("(?i)\\bconvertto-securestring\\s+(?:-string\\s+)?" + quotedOrWord)},
	// XML: the name in an attribute or in the element before
	{[]string{"</"}, regexp.MustCompile(`<[A-Za-z][A-Za-z0-9_:.\-]*\s[^<>]*?\b(?:name|key|id)=["'](?P<n>[^"'\s]+)["'][^<>]*>(?P<v>[^<>]+)</`)},
	{[]string{"<value>"}, regexp.MustCompile(`<(?:name|key)>\s*(?P<n>[^<>\s]+)\s*</(?:name|key)>\s*<value>(?P<v>[^<>]+)</value>`)},
	// What is left behind a value that was cut at an escaped quote
	{[]string{"redacted", "********"}, regexp.MustCompile(`[=:]\s*"(?:REDACTED|[^"\s*]{0,4}\*{8})"(?P<v>[A-Za-z0-9][^"\s,;)]*)"`)},
	// Ruby, without brackets
	{[]string{"jwt.encode", "jwt.decode", "pkey::"}, regexp.MustCompile(`\b(?:JWT\.(?:en|de)code|PKey::\w+\.new)\s+[^,()\n]+,\s*(?:'(?P<v>[^'\n]+)'|"(?P<v>[^"\n]+)")`)},
	// Keys known by their start
	{[]string{"sk-", "hf_", "aiza", "p8e-"}, regexp.MustCompile(`\b(?P<v>(?:sk-|hf_|AIza|p8e-)[A-Za-z0-9_\-]{16,})`)},
	// Headers in a text
	{[]string{"bearer", "basic"}, regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+(?P<v>[A-Za-z0-9+/_.~\-]{8,}={0,2})`)},
}

// passwordForms are forms of the word "password", which is in most texts about a
// weakness. They read the text in lower case and start with the word itself:
// that is many times faster than a word that may be written in any case. before
// must match what stands in front.
var passwordForms = []struct{ re, before *regexp.Regexp }{
	// with password 'x', set password = 'x'
	{regexp.MustCompile(`password\s*=?\s*\\?'(?P<v>[^'\n]+?)\\?'`),
		regexp.MustCompile(`\b(?:with|encrypted|login|user\s+\S+|role\s+\S+|set|superuser)\s+$`)},
	// password('x'), password for app = password('x')
	{regexp.MustCompile(`password(?:\s+for\s+\S+)?\s*(?:=\s*)?(?:password)?\(\s*\\?'(?P<v>[^'\n]+?)\\?'\s*\)`),
		regexp.MustCompile(`(?:^|[^a-z0-9_])$`)},
}

// maxBefore is how much of the text in front of a match is read.
const maxBefore = 160

func (s *scanner) passwords() {
	text := asciiLower(s.text)
	for _, f := range passwordForms {
		for _, m := range f.re.FindAllStringSubmatchIndex(text, -1) {
			if f.before.MatchString(text[max(0, m[0]-maxBefore):m[0]]) && !noSecret(s.text[m[2]:m[3]]) {
				s.add(m[2], m[3])
			}
		}
	}
}

// asciiLower is s with A to Z in lower case: every place stays where it is,
// which strings.ToLower does not promise.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// patterns finds the values of textForms. lower is the text in lower case.
func (s *scanner) patterns(lower string) {
	if strings.Contains(lower, "password") {
		s.passwords()
	}
	for _, f := range textForms {
		if !containsAny(lower, f.hint) {
			continue
		}
		names := f.re.SubexpNames()
		for _, m := range f.re.FindAllStringSubmatchIndex(s.text, -1) {
			name, user, from, to := "", "", -1, -1
			for g := 1; g < len(names); g++ {
				switch {
				case m[2*g] < 0:
				case names[g] == "n":
					name = s.text[m[2*g]:m[2*g+1]]
				case names[g] == "u":
					user = s.text[m[2*g]:m[2*g+1]]
				case names[g] == "v":
					from, to = m[2*g], m[2*g+1]
				}
			}
			if from < 0 {
				continue
			}
			v := s.text[from:to]
			if user != "" && addressKinds[strings.ToLower(user)] {
				continue // mailto:app@example.com
			}
			if noSecret(v) || name != "" && !isShownName(name) {
				continue
			}
			if f.hint[0] == "bearer" && !looksRandom(v) {
				continue // "basic authentication"
			}
			if f.hint[0] == "sk-" && len(severalDigits.FindAllString(v, -1)) < 4 {
				continue // a word with the same start
			}
			s.add(from, to)
		}
	}
}

var severalDigits = regexp.MustCompile(`[0-9]`)

var addressKinds = wordSet("mailto sip sips xmpp acct pkg npm git ssh im tel docker image")

// cookieParts are what a cookie holds beside its value.
var cookieParts = wordSet("path expires max-age domain samesite priority version")

// cookies hides the values in the cookies text[from:to].
func (s *scanner) cookies(from, to int) {
	for at := from; at < to; {
		end := to
		if n := strings.IndexByte(s.text[at:to], ';'); n >= 0 {
			end = at + n
		}
		if eq := strings.IndexByte(s.text[at:end], '='); eq >= 0 {
			if v := at + eq + 1; !cookieParts[strings.ToLower(strings.TrimSpace(s.text[at:at+eq]))] && !noSecret(s.text[v:end]) {
				s.add(v, end)
			}
		}
		at = end + 1
	}
}

func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// pairs finds name=value in the literal text[from:to]: a connection string, a
// query, the option of a command.
func (s *scanner) pairs(from, to int) {
	t := s.text[from:to]
	ends := "&;\"'`<>\n"
	if !strings.Contains(t, ";") {
		ends += " \t,)"
	}
	for i := 0; i < len(t); i++ {
		if t[i] != '=' {
			continue
		}
		if i+1 < len(t) && (t[i+1] == '=' || t[i+1] == '>' || t[i+1] == '~') {
			i++
			continue
		}
		end := len(strings.TrimRight(t[:i], " \t"))
		start := end
		for start > 0 && (isNamePart(t[start-1]) || t[start-1] == '.' || t[start-1] == '-') {
			start--
		}
		name := t[start:end]
		if !isShownName(name) {
			continue
		}
		v := i + 1
		for v < len(t) && (t[v] == ' ' || t[v] == '\t') {
			v++
		}
		stop := len(t)
		if n := strings.IndexAny(t[v:], ends); n >= 0 {
			stop = v + n
		}
		value := strings.TrimRight(t[v:stop], " \t\\")
		if noSecret(value) || dotted.MatchString(value) && !strings.ContainsAny(value, "0123456789") || fewDigits.MatchString(value) && len(name) <= 4 {
			continue
		}
		s.add(from+v, from+v+len(value))
		i = stop - 1
	}
}
