package safetext

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const wordSecret = "secret"

// The names of a secret, in lower case. A text "key" behind one of keyNames
// ("api_key", "api-key", "apikey") is one too.
var (
	secretNames = []string{
		"password", "passwd", "pwd", wordSecret, "token",
		"clientsecret", "accesstoken", "refreshtoken", "idtoken", "authtoken",
	}
	keyNames = []string{"api", "access", wordSecret, "private"}
	// endsAnyName are those no other word ends in: they count right behind
	// letters and digits too (PGPASSWORD, userpasswd).
	endsAnyName = map[string]bool{"password": true, "passwd": true}
)

// secretNameEnds reports whether the name in front of text[end] ends in the
// name of a secret: the whole name, or behind other words, as environment
// variables and settings have them (DB_PASSWORD, db-password, dbPassword).
// "auth" with words in front of it is a setting (basic_auth: digest).
func secretNameEnds(text string, end int) bool {
	if end == 0 {
		return false
	}
	switch text[end-1] | 0x20 {
	case 'd', 'h', 'n', 't', 'y':
	default:
		return false
	}
	for _, name := range secretNames {
		if nameEnds(text, end, name) || endsAnyName[name] && beforeWord(text, end, name) >= 0 {
			return true
		}
	}
	if at := beforeWord(text, end, "auth"); at >= 0 {
		return at == 0 || !isNameByte(text[at-1])
	}
	at := beforeWord(text, end, "key")
	if at <= 0 {
		return false
	}
	if text[at-1] == '_' || text[at-1] == '-' {
		at--
	}
	for _, name := range keyNames {
		if nameEnds(text, at, name) {
			return true
		}
	}
	return false
}

// nameEnds reports whether text[:end] ends in word, and word begins there: at
// the start of the name, behind "_" or "-", or at a capital (dbPassword,
// DBPassword).
func nameEnds(text string, end int, word string) bool {
	at := beforeWord(text, end, word)
	if at <= 0 {
		return at == 0
	}
	before, first := text[at-1], text[at]
	if before == '_' || !isNameByte(before) {
		return true
	}
	if !isCapital(first) {
		return false
	}
	return !isCapital(before) || at+1 < end && !isCapital(text[at+1])
}

// beforeWord returns where word starts when text[:end] ends in it, in any
// case, and -1 when it does not. The letters that are "s" and "k" to a program
// that ignores case count too.
func beforeWord(text string, end int, word string) int {
	for i := len(word) - 1; i >= 0; i-- {
		switch {
		case end == 0:
			return -1
		case text[end-1]|0x20 == word[i] && text[end-1] < utf8.RuneSelf:
			end--
		case word[i] == 's' && strings.HasSuffix(text[:end], "\u017f"):
			end -= len("\u017f")
		case word[i] == 'k' && strings.HasSuffix(text[:end], "\u212a"):
			end -= len("\u212a")
		default:
			return -1
		}
	}
	return end
}

func isCapital(c byte) bool { return c >= 'A' && c <= 'Z' }

func isNameByte(c byte) bool {
	return c == '_' || isCapital(c) || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

// settings are the values beside the name of a secret that say how things are
// set and not what the secret is.
var settings = map[string]bool{
	"true": true, "false": true, "null": true, "none": true, "undefined": true, "empty": true, "unset": true, "missing": true,
	"required": true, "optional": true, "enabled": true, "disabled": true,
	"basic": true, "bearer": true, "digest": true, "ntlm": true, "kerberos": true,
	"oauth": true, "oauth2": true, "saml": true, "oidc": true, "mtls": true,
}

const longestSetting = len("undefined")

// closingMarks can stand behind a value that has no quotes.
const closingMarks = "],;.:)>}\"'\\"

var (
	// referenceRE is a value that says where the secret comes from: ${DB_PASSWORD},
	// ${{ secrets.X }}, {{ .Values.x }}, $DB_PASSWORD, $(openssl rand -hex 24). One
	// with a default in it (${DB_PASSWORD:-value}) is no reference.
	referenceRE = regexp.MustCompile(`^(?:(?:\$\{\{?|\{\{)\s*[A-Za-z_.][\w.\-]*(?::?[\-?])?\s*\}\}?|\$[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)[\],;.:)>}"'\\]*$|^\$\([a-z]+(?:[\s)]|$)`)
	// pathRE is a value that is the path of a file or an address in lower case.
	pathRE = regexp.MustCompile(`^(?:/[a-z][a-z0-9._\-]*){2,}/?[\],;:)>}"'\\]*$`)
)

// saysNoSecret reports whether a value beside the name of a secret is a
// setting, a reference, a path or hidden already.
func saysNoSecret(value string) bool {
	if value == "" {
		return false
	}
	switch value[0] {
	case '$', '{':
		return referenceRE.MatchString(value)
	case '/':
		return pathRE.MatchString(value)
	case '*': // hidden already
		return strings.TrimLeft(value, "*"+closingMarks) == ""
	}
	word := strings.TrimRight(value[:min(len(value), longestSetting+1)], closingMarks)
	return settings[strings.ToLower(word)] && strings.TrimLeft(value[len(word):], closingMarks) == ""
}

// schemaWords are the names inside an object that describe a field with a
// secret's name (a JSON schema) and do not hold its value.
var schemaWords = map[string]bool{
	"type": true, "format": true, "description": true, "title": true, "pattern": true, "$ref": true,
	"minLength": true, "maxLength": true, "readOnly": true, "writeOnly": true,
}

// SecretField says how to treat what a field with this name holds: value is
// true when a text or number in it is a secret, below when everything inside a
// list or object in it is one too. A field has its value to itself, so names too
// common in text count here (pass, cookie), and so do plurals. In a field that
// says how to sign in, the fields inside go by their own names: a user name
// stays.
func SecretField(name string) (value, below bool) {
	end := len(name)
	if end > 0 && name[end-1]|0x20 == 's' && !strings.HasSuffix(strings.ToLower(name), "pass") {
		end--
	}
	for _, group := range []string{"auth", "authorization", "credential"} { //nolint:goconst // words of field names
		if beforeWord(name, end, group) == 0 || group == "credential" && nameEnds(name, end, group) {
			return true, false
		}
	}
	for _, word := range []string{"pass", "passphrase", "cookie"} {
		if nameEnds(name, end, word) {
			return true, true
		}
	}
	is := secretNameEnds(name, end)
	return is, is
}

// RedactField is RedactionPlaceholder for the text of a field SecretField
// names, unless the text says how things are set (password: required) or where
// the secret is (${DB_PASSWORD}). An empty text stays empty.
func RedactField(text string) string {
	if text = strings.TrimSpace(text); text == "" || saysNoSecret(text) {
		return text
	}
	return RedactionPlaceholder
}
