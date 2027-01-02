// Package codesecret hides credentials in lines of source code and
// configuration, for code that is stored, shown or sent on.
//
// The report format's own masking (ctis.RedactCodeSecrets) runs first. On
// top of it Mask knows the forms that write a value without quotes: .env,
// shell, Dockerfile, YAML, properties and INI. Only the value goes; the name,
// the separator, a trailing comment and every line break stay, so the code
// stays readable and line numbers stay right.
//
// Received is for code on its way into the store: what it hides is gone for
// good. Mask is for code that is shown or sent on, and hides more. Both read
// one table (forms).
package codesecret

import (
	"path"
	"regexp"
	"strings"

	"github.com/openctemio/ctis/v2"
)

// Hidden stands in place of a value. No character of the value is kept.
const Hidden = "********"

// fileKind decides how a value without quotes is read: in configuration it is
// the value itself, in source code it is an expression.
type fileKind int

const (
	kindUnknown fileKind = iota // no known extension: the value, unless it reads as code
	kindConfig                  // the value itself
	kindShell                   // the value ends at the first space
	kindCode                    // an expression, unless it looks random
	kindProse                   // documentation: sentences stay
	kindText                    // texts of a user interface: only what looks random
)

var kindByExt = func() map[string]fileKind {
	m := map[string]fileKind{}
	for k, exts := range map[fileKind]string{
		kindConfig: "env yaml yml json json5 jsonc toml ini properties conf cfg cnf config xml plist",
		kindShell:  "sh bash zsh ksh fish ps1 bat cmd dockerfile",
		kindProse:  "md mdx rst txt adoc markdown",
		kindCode: "go ts tsx js jsx mjs cjs mts cts vue svelte py pyi rb rake gemspec rbs java kt kts scala groovy gradle cs cshtml razor vb fs " +
			"php c h cc cpp hpp rs swift m mm dart ex exs erl hs lua pl pm r jl clj sql tf hcl bicep nix rego proto graphql css scss " +
			"html htm erb ejs hbs jsp sol ipynb",
	} {
		for e := range strings.FieldsSeq(exts) {
			m[e] = k
		}
	}
	return m
}()

var (
	templateExt = regexp.MustCompile(`\.(?:tpl|tmpl|template|j2|jinja2?|example|sample|dist|bak|orig|erb)$`)
	textDir     = regexp.MustCompile(`(?:^|/)(?:locales?|i18n|l10n|lang|langs|languages|translations?|messages)/`)
	textFile    = regexp.MustCompile(`^(?:locale|messages)[_\-.]`)
)

func kindOf(file string) fileKind {
	p := strings.ToLower(strings.ReplaceAll(file, `\`, "/"))
	base := path.Base(p)
	if loc := templateExt.FindStringIndex(base); len(loc) > 0 && loc[0] > 0 {
		base = base[:loc[0]]
	}
	switch {
	case strings.HasPrefix(base, "dockerfile"), base == "makefile", base == "jenkinsfile":
		return kindShell
	case textDir.MatchString(p), textFile.MatchString(base):
		return kindText
	case strings.HasPrefix(base, ".env"):
		return kindConfig
	}
	return kindByExt[strings.TrimPrefix(path.Ext(base), ".")]
}

const nameRE = `[A-Za-z_][A-Za-z0-9_.\-]*`

var (
	// credentialName: the name ends in a word for a credential, so
	// "password_min_length" and "secretName" are none.
	credentialName = regexp.MustCompile(`(?i)(?:^|[._\-])(?:pass|passwd|password|passphrase|pwd|secret|token|credentials?|` +
		`(?:api|access|secret|private|auth|account|shared|master|signing|encryption|encrypt|app|jwt|hmac)[._\-]?key|apikey)(?:[_\-]?[0-9]{1,2})?$`)
	// existingSecret names a secret object, not its value.
	existingSecret = regexp.MustCompile(`(?i)existing[_\-.]?secret`)
	camelBorder    = regexp.MustCompile(`([a-z0-9])([A-Z])`)

	// assignment is a line `name = value` or `name: value`, with what may
	// stand before the name (comment sign, list dash, export).
	assignment = regexp.MustCompile(`^(\s*(?:[#;]+|//+)?\s*(?:-\s+)?(?:(?:export|set|setx|ENV|ARG|declare\s+-x|local|readonly)\s+)?["']?(?:\$env:)?)(` +
		nameRE + `)(["']?\s*(?::=|[:=])\s*)(\S.*)$`)
	// inline is `name=value` inside a line, option a command's `--name value`.
	inline = regexp.MustCompile("(^|[\\s;&?\"'`(,{|])((?:--?)?" + nameRE + ")=([^\\s\"'`;&,)}|<>]+)")
	option = regexp.MustCompile("(^|\\s)(--?" + nameRE + ")(\\s+)([^\\s\"'`;&|<>\\-][^\\s\"'`;&|<>]*)")
	// flowPair is a pair of a YAML flow map, element an XML element, nameValue
	// a name and its value side by side ({"name": "X", "value": "y"}).
	flowPair   = regexp.MustCompile("([{,]\\s*[\"']?)(" + nameRE + ")([\"']?\\s*:\\s+)([^\\s\"',{}\\[\\]]+)")
	element    = regexp.MustCompile("(<)(" + nameRE + ")((?:\\s[^<>]*)?>)([^<>]+)</")
	nameValue  = regexp.MustCompile("(?i)(\\b(?:name|key)[\"']?\\s*[:=]\\s*[\"']?)(" + nameRE + ")([\"']?\\s*,?\\s*[\"']?value[\"']?\\s*[:=]\\s*)(\"[^\"]+|'[^']+|[^\\s\"',{}<>]+)")
	dockerPair = regexp.MustCompile(`^(\s*(?:ENV|ARG)\s+)(` + nameRE + `)(\s+)([^\s=].*)$`)

	commentLine   = regexp.MustCompile(`^\s*(?:#|;|//|\*|<!--|--\s)`)
	commentStart  = regexp.MustCompile(`\s+(?:#|//)`)
	severalWords  = regexp.MustCompile(`^\S+\s+\S`)
	firstWord     = regexp.MustCompile(`^\S+`)
	colonAndSpace = regexp.MustCompile(`:\s`)
	blockScalar   = regexp.MustCompile(`^[|>][+\-0-9]*(?:\s*#.*)?$`)

	// What stands for a value kept elsewhere.
	reference = regexp.MustCompile(`^(?:\$[{(]|\$\.|\$[0-9]$|\$[A-Z_][A-Z0-9_]*$|\{\{|\{%|%[({]|%[sdv]$|<[^<>]*>$|@\{|@[A-Za-z_]+@$|` +
		`!(?:Ref|Sub|GetAtt|ImportValue|Join|secret|vault|env|reference|If|Select|FindInMap)\b|(?i:env|vault|ssm|secretref):|(?i:op)://|arn:aws|` +
		`process\.env\b|os\.(?:environ|getenv)\b|System\.getenv\b|import\.meta\.env\b|\.\.\.$)`)
	// maskedValue is a value masked as a whole, or in a form written by this
	// product: ctis keeps four characters, evidence writes a placeholder. A
	// value that only holds asterisks or such a word is a value.
	maskedValue = regexp.MustCompile(`^(?:[*•]+|\[?REDACTED\]?|.{4}\*{8}|«secret:[a-z_]{1,32}#[0-9]{1,4}»)$`)
	// prefixedMask is a mask after a start that may be public ("glpat-").
	prefixedMask = regexp.MustCompile("^[^\\s*\"'`]{1,32}\\*{8}$")
	filePath     = regexp.MustCompile(`^(?:\.{0,2}/|~/|[A-Za-z]:\\)[a-z0-9._\-]*[a-z][a-z0-9._\-]*(?:[/\\][a-z0-9._\-]+)+/?$`)
	fileName     = regexp.MustCompile(`^[A-Za-z0-9_.\-/~]*[A-Za-z0-9_\-]\.(?i:ya?ml|json|toml|pem|key|crt|cer|jks|p12|pfx|txt|env|conf)$`)
	version      = regexp.MustCompile(`^[\^~]?[0-9]{1,4}\.[0-9]{1,5}\.[0-9]{1,5}$`)
	// lookup is a call that fetches the value; scripts inside YAML have them.
	lookup    = regexp.MustCompile(`^(?i:[a-z0-9_.]*(?:get|read|load|fetch|lookup|find|env)[a-z0-9_.]*)\(.*\)$`)
	fewDigits = regexp.MustCompile(`^[0-9]{1,3}$`)
	scheme    = regexp.MustCompile(`^(?i:bearer|basic|token)\s+`)

	// What reads as code.
	call       = regexp.MustCompile(`^(?:new\s+|await\s+)?[A-Za-z_$][A-Za-z0-9_$.:>\-]*\(`)
	codeStart  = regexp.MustCompile("^(?:\\$[A-Za-z_]|@[A-Za-z]|[(`>~])")
	dotted     = regexp.MustCompile(`^&?\*?[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|->|::|\?\.)[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?)+$`)
	randomRune = regexp.MustCompile(`^[A-Za-z0-9_\-+/=!@#%^&~]+$`)
	plainName  = regexp.MustCompile(`^[A-Za-z_]+[0-9]{0,3}$`)
)

// hinted is a cheap first look at lower-case text: without one of these words
// it holds no credential's name.
func hinted(lower string) bool {
	for _, w := range [...]string{"pass", "pwd", "secret", "token", "credential", "key"} {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// sharedRulesApply reports whether ctis.RedactCodeSecrets can find anything
// in lower-case text. It costs about half a millisecond per KB, too much for
// a page of findings of which most hold no credential. Code on receipt always
// goes through it (ingest), so a form it learns later is masked there even
// before it is listed here.
func sharedRulesApply(lower string) bool {
	for _, w := range [...]string{"://", "-----begin", "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
		"xox", "sk_live_", "rk_live_", "aiza", "eyj"} {
		if strings.Contains(lower, w) {
			return true
		}
	}
	if !strings.ContainsAny(lower, "\"'`") {
		return false
	}
	for _, w := range [...]string{"pass", "pwd", "secret", "token", "credential"} {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return strings.Contains(lower, "key") && (strings.Contains(lower, "api") || strings.Contains(lower, "access") ||
		strings.Contains(lower, "private") || strings.Contains(lower, "auth"))
}

// noValue are the words that say "a value goes here" or "none".
var noValue = func() map[string]bool {
	m := map[string]bool{}
	for w := range strings.FieldsSeq("true false yes no on off null nil none undefined string str text int integer number bool boolean object " +
		"array any bytes required optional read write inherit disabled enabled void char varchar same-origin omit") {
		m[w] = true
	}
	return m
}()

// maskSharedForms applies the rules of the report format.
func maskSharedForms(code string, _ fileKind) string {
	if sharedRulesApply(lowered(code)) {
		return sharedRules(code)
	}
	return code
}

// lowered is s in lower case; "ſ" counts as an s where case is ignored.
func lowered(s string) string {
	return strings.ReplaceAll(strings.ToLower(s), "ſ", "s")
}

// names are the names a pass over lines takes for those of a credential. hint is
// a cheap first look at lower-case text that holds none.
type names struct {
	is   func(name string) bool
	hint func(lower string) bool
}

// maskNamed hides the values of the names n, line by line.
func maskNamed(code string, kind fileKind, n names) string {
	if !n.hint(lowered(code)) {
		return code
	}
	lines := strings.Split(code, "\n")
	block := -1        // indent of the block scalar the line may belong to
	afterName := false // the line before was `name: <a credential's name>`
	for i, raw := range lines {
		line, cr := strings.CutSuffix(raw, "\r")
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if block >= 0 {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if indent > block {
				if !harmless(line, kind) {
					line = line[:indent] + Hidden
				}
				lines[i] = withCR(line, cr)
				continue
			}
			block = -1
		}
		named := afterName
		afterName = false
		lower := strings.ToLower(line)
		if !named && !n.hint(lower) {
			continue
		}
		m := assignment.FindStringSubmatch(line)
		if m != nil && kind != kindCode {
			before, name, sep, value := m[1], m[2], m[3], m[4]
			colon := !strings.Contains(sep, "=")
			afterName = colon && strings.EqualFold(name, "name") && n.is(strings.Trim(strings.TrimSpace(value), `"',`))
			if n.is(name) || named && strings.EqualFold(name, "value") {
				if colon && kind != kindText && blockScalar.MatchString(value) {
					block = indent
					continue
				}
				if masked, decided := maskAssigned(line, sep, value, kind); decided {
					lines[i] = withCR(before+name+sep+masked, cr)
					continue
				}
			}
		}
		if kind == kindShell {
			if d := dockerPair.FindStringSubmatch(line); len(d) > 4 && n.is(d[2]) && !harmless(d[4], kind) {
				lines[i] = withCR(d[1]+d[2]+d[3]+Hidden, cr)
				continue
			}
		}
		lines[i] = withCR(maskInside(n, line, lower, kind), cr)
	}
	return strings.Join(lines, "\n")
}

// maskInside masks the forms that can stand anywhere in a line. Each pattern
// runs only on a line with the sign it needs. lower is line in lower case.
func maskInside(n names, line, lower string, kind fileKind) string {
	if strings.Contains(line, "=") {
		line = replaceValue(n, inline, line, 2, 3, kind)
	}
	if strings.Contains(line, "-") {
		line = replaceValue(n, option, line, 2, 4, kind)
	}
	if strings.Contains(line, ":") && strings.ContainsAny(line, "{,") {
		line = replaceValue(n, flowPair, line, 2, 4, kind)
	}
	if strings.Contains(line, "</") {
		line = replaceValue(n, element, line, 2, 4, kind)
	}
	if strings.Contains(lower, "value") {
		line = replaceValue(n, nameValue, line, 2, 4, kind)
	}
	return line
}

func withCR(line string, cr bool) string {
	if cr {
		return line + "\r"
	}
	return line
}

func isCredentialName(name string) bool {
	name = strings.TrimLeft(name, "-")
	if len(name) > 128 || existingSecret.MatchString(name) {
		return false
	}
	return credentialName.MatchString(camelBorder.ReplaceAllString(name, "${1}_${2}"))
}

// maskAssigned masks the value of a line that assigns a credential. decided
// is false when the line is not such an assignment after all, and the forms
// inside a line are tried.
func maskAssigned(line, sep, value string, kind fileKind) (masked string, decided bool) {
	if value[0] == '{' || value[0] == '[' {
		return "", false
	}
	quoted := value[0] == '"' || value[0] == '\''
	colon := !strings.Contains(sep, "=")
	if kind == kindText {
		c := strings.Trim(strings.Trim(strings.TrimSpace(value), ",;"), `"'`)
		if looksRandom(c) && !harmless(c, kind) {
			value = strings.Replace(value, c, Hidden, 1)
		}
		return value, true
	}
	if colon && kind != kindProse && !colonAndSpace.MatchString(sep) && sep[0] != '"' && sep[0] != '\'' {
		return "", false // "a:b" is no YAML pair
	}
	if kind == kindProse || commentLine.MatchString(line) {
		if !quoted && severalWords.MatchString(value) || colon && !strings.ContainsAny(value, "0123456789") {
			return "", false // a sentence
		}
	}
	value, rest := cutValue(value, kind)
	if quoted {
		q := value[:1]
		inner, closed := strings.CutSuffix(value[1:], q)
		if harmless(inner, kind) {
			return value + rest, true
		}
		if closed {
			return q + Hidden + q + rest, true
		}
		return q + Hidden + rest, true
	}
	bare := strings.TrimRight(value, `,;"'`)
	if harmless(bare, kind) {
		return value + rest, true
	}
	return Hidden + value[len(bare):] + rest, true
}

// cutValue splits a value from what follows it: the rest of a quoted value's
// line, the next word of a command, or a comment.
func cutValue(v string, kind fileKind) (value, rest string) {
	if q := v[0]; q == '"' || q == '\'' {
		for i := 1; i < len(v); i++ {
			switch {
			case v[i] == '\\' && q == '"':
				i++
			case v[i] == q:
				return v[:i+1], v[i+1:]
			}
		}
		return v, ""
	}
	end := len(strings.TrimRight(v, " \t"))
	if kind == kindShell {
		end = firstWord.FindStringIndex(v)[1]
	} else if c := commentStart.FindStringIndex(v); c != nil {
		end = c[0]
	}
	return v[:end], v[end:]
}

// replaceValue hides group value of each match whose group name is a
// credential's name.
func replaceValue(names names, re *regexp.Regexp, line string, name, value int, kind fileKind) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(line, -1) {
		from, to := m[2*value], m[2*value+1]
		if line[from] == '"' || line[from] == '\'' {
			from++ // the quote stays
		}
		n, v := line[m[2*name]:m[2*name+1]], line[from:to]
		if !names.is(n) || harmless(v, kind) {
			continue
		}
		if (kind == kindCode || kind == kindProse || kind == kindText) && !looksRandom(v) {
			continue
		}
		b.WriteString(line[last:from])
		b.WriteString(Hidden)
		last = to
	}
	if last == 0 {
		return line
	}
	return b.String() + line[last:]
}

// hiddenKey is a private key as ctis.SecretLines leaves it: the BEGIN and END
// lines, or a text that ends before the END, and nothing between them but
// masks and the number of hidden lines. What may stand beside them (a comment
// sign, quotes, "\n") is too little to hold a secret.
var hiddenKey = func() *regexp.Regexp {
	const label = `(?:(?:(?:RSA|DSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY)-----`
	const beside = "[ \\t\\\\nr\"'`+,;#*|>]{0,32}"
	return regexp.MustCompile(`-----BEGIN ` + label + beside +
		`(?:\r?\n[ \t]*\[hidden, [0-9]{1,6} lines\]\r?(?:\n` + beside + `)?)?(?:-----END ` + label + `|\z)`)
}()

// sharedRules applies ctis.RedactCodeSecrets to all but the keys hidden
// before: it would take their kind and their line numbers away.
func sharedRules(code string) string {
	var b strings.Builder
	last := 0
	for _, m := range hiddenKey.FindAllStringIndex(code, -1) {
		b.WriteString(ctis.RedactCodeSecrets(code[last:m[0]]))
		b.WriteString(code[m[0]:m[1]])
		last = m[1]
	}
	if last == 0 {
		return ctis.RedactCodeSecrets(code)
	}
	return b.String() + ctis.RedactCodeSecrets(code[last:])
}

// isMask reports a value that is a mask and nothing else. A start that stays
// readable must be one that ctis itself leaves of a token: a value that merely
// ends in asterisks is a value.
func isMask(v string) bool {
	if maskedValue.MatchString(v) {
		return true
	}
	if !prefixedMask.MatchString(v) {
		return false
	}
	// The pattern lets no quote through; said again here, where the text is
	// put between quotes.
	start := strings.ReplaceAll(strings.TrimSuffix(v, Hidden), `"`, "")
	return ctis.SecretLines(`password = "`+start+`0a1B2c3D4e5F6g7H8i9J"`) == `password = "`+start+Hidden+`"`
}

// harmless reports a value that holds no secret: none at all, one masked
// before, a type, a reference to where the secret is kept, or (outside
// configuration) an expression.
func harmless(v string, kind fileKind) bool {
	c := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(v), ",;"))
	c = strings.TrimSpace(strings.Trim(strings.TrimLeft(c, ":"), "\\\"'`"))
	switch {
	case c == "", c == "~", c[0] == '{', c[0] == '[':
		return true
	case isMask(scheme.ReplaceAllString(c, "")):
		return true
	case strings.HasPrefix(c, "=="), strings.HasPrefix(c, "!="), strings.HasPrefix(c, "=>"):
		return true
	case strings.HasPrefix(c, "-----BEGIN "), strings.HasPrefix(c, "-----END "):
		return true
	case noValue[strings.TrimRight(strings.ToLower(c), ".")], blockScalar.MatchString(c), version.MatchString(c), fewDigits.MatchString(c):
		return true
	case reference.MatchString(scheme.ReplaceAllString(c, "")), filePath.MatchString(c), fileName.MatchString(c), lookup.MatchString(c):
		return true
	}
	switch strings.ToLower(strings.Trim(c, "[]<>()")) {
	case "redacted", "hidden", "masked":
		return true
	}
	if kind == kindConfig {
		return false
	}
	if call.MatchString(c) || codeStart.MatchString(c) {
		return true
	}
	return (kind == kindCode || kind == kindProse) && dotted.MatchString(c)
}

// looksRandom reports a value that is no name or expression of source code.
func looksRandom(v string) bool {
	c := strings.Trim(strings.TrimSpace(v), ",;")
	return len(c) >= 8 && randomRune.MatchString(c) && strings.ContainsAny(c, "0123456789") &&
		strings.ContainsFunc(c, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) &&
		!plainName.MatchString(c) && !dotted.MatchString(c)
}
