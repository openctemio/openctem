package aimask

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Secrets sent to a model under the organization's control (RealSecrets) and
// taken out of its answer again (docs/specs/ai-masking-per-connection.md).

// kindPrivateKey is the redactor's name for a private key block.
const kindPrivateKey = "private_key"

// kindCookie is its name for the value of a cookie.
const kindCookie = "cookie"

// secretParts are the values to look for in an answer: the secret itself and
// the pieces a model could repeat alone.
func secretParts(kind, value string) []string {
	parts := []string{value}
	switch {
	case kind == kindPrivateKey:
		for _, line := range keyBreakRE.Split(value, -1) {
			if line = strings.TrimSpace(line); len(line) >= 16 && !strings.HasPrefix(line, "-----") {
				parts = append(parts, line)
			}
		}
	case strings.HasPrefix(kind, "url_"):
		if v, err := url.QueryUnescape(value); err == nil {
			parts = append(parts, v)
		}
		if v, err := url.PathUnescape(value); err == nil {
			parts = append(parts, v)
		}
	default:
		if v := innerValue(value); v != value && (len(v) >= minPiece || len(v) >= minWord && lettersAndDigits([]rune(v))) {
			parts = append(parts, v)
		}
	}
	for _, p := range slices.Clone(parts) {
		parts = append(parts, words(p)...)
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		// A model repeats a secret as it reads it: without the characters
		// nobody sees.
		for _, v := range []string{p, safetext.WithoutHidden(p)} {
			if strings.TrimSpace(v) != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	return out
}

// keyBreakRE is the end of a line of a key, also as a JSON string has it.
var keyBreakRE = regexp.MustCompile(`\r?\n|(?:\\+r)?\\+n`)

// innerValue is the value alone where more stands around it: the default of a
// reference (${NAME:-value}), a value behind stars, the first field of a
// connection string (value;Server=db).
func innerValue(value string) string {
	if strings.HasPrefix(value, "${") {
		if _, v, ok := strings.Cut(value, ":-"); ok {
			value, _, _ = strings.Cut(v, "}")
		}
	}
	value, _, _ = strings.Cut(strings.TrimLeft(value, "*"), ";")
	return value
}

// rawPassword is the password of a URL as it was written.
func rawPassword(u *url.Userinfo, decoded string) string {
	if _, raw, ok := strings.Cut(u.String(), ":"); ok {
		return raw
	}
	return decoded
}
