package aimask

import (
	"net/url"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

// Secrets sent to a model under the organization's control (RealSecrets) and
// taken out of its answer again (docs/specs/ai-masking-per-connection.md).

// kindPrivateKey is the redactor's name for a private key block.
const kindPrivateKey = "private_key"

// kindCookie is its name for the value of a cookie.
const kindCookie = "cookie"

// minLooseSecret is the length from which a secret is removed wherever it
// stands; a shorter one only as a word of its own.
const minLooseSecret = 6

// secretParts are the values to look for in an answer: the secret itself and
// the pieces a model could repeat alone.
func secretParts(kind, value string) []string {
	parts := []string{value}
	switch {
	case kind == kindPrivateKey:
		for _, line := range strings.Split(value, "\n") {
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

// removeSecrets replaces every sent secret in text, longest first, and what
// the shared redactor recognizes on top. Without sent secrets text is
// returned as it is.
func removeSecrets(text string, sent []string) string {
	if len(sent) == 0 || text == "" {
		return text
	}
	byLength := append([]string(nil), sent...)
	sort.Slice(byLength, func(i, j int) bool { return len(byLength[i]) > len(byLength[j]) })
	for _, s := range byLength {
		text = removeSecret(text, s)
	}
	return safetext.RedactSecrets(text)
}

func removeSecret(text, secret string) string {
	var b strings.Builder
	for {
		i := strings.Index(text, secret)
		if i < 0 {
			b.WriteString(text)
			return b.String()
		}
		end := i + len(secret)
		if len(secret) < minLooseSecret && (wordBefore(text[:i]) || wordAfter(text[end:])) {
			b.WriteString(text[:end])
		} else {
			b.WriteString(text[:i])
			b.WriteString(safetext.RedactionPlaceholder)
		}
		text = text[end:]
	}
}

func wordBefore(s string) bool {
	r, n := utf8.DecodeLastRuneInString(s)
	return n > 0 && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

func wordAfter(s string) bool {
	r, n := utf8.DecodeRuneInString(s)
	return n > 0 && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

// rawPassword is the password of a URL as it was written.
func rawPassword(u *url.Userinfo, decoded string) string {
	if _, raw, ok := strings.Cut(u.String(), ":"); ok {
		return raw
	}
	return decoded
}
