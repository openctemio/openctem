package logger

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/openctemio/openctem/server/pkg/safetext"
)

const redacted = "[REDACTED]"

var (
	// scheme://user:password@host: keep scheme and host, drop the userinfo.
	urlUserinfoRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^\s/]*@`)
	// key=value, key: value, "key":"value" where the key names a secret.
	// The value may be preceded by an auth scheme ("Authorization: Bearer x").
	secretKVRe = regexp.MustCompile(`(?i)\b([\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|credential|private[_-]?key)[\w.-]*["']?\s*[=:]\s*)(?:(?:bearer|basic)\s+)?("[^"]*"|'[^']*'|[^\s,;&"']+)`)
	bearerRe   = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	basicRe    = regexp.MustCompile(`(?i)\bbasic\s+([A-Za-z0-9+/]{12,}={0,2})`)
	hexRunRe   = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
	b64RunRe   = regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`)
)

// hideSecrets hides the secrets the platform's one finder knows, and then the
// credentials of the URLs. The finder goes first: it knows where a value ends
// that has a URL inside. Every message and field of a log line passes here.
func hideSecrets(s string) string {
	return RedactURLs(safetext.RedactSecrets(s))
}

// maxSecretTail is how far behind the end of a cut the end of a secret is
// looked for.
const maxSecretTail = 8 << 10

// cutHidden hides the secrets of s and returns at most maxLen bytes of it. What
// a cut leaves of a secret has no shape any more, so the secret or word at the
// cut is read to its end first.
func cutHidden(s string, maxLen int) string {
	if len(s) > maxLen {
		s = safetext.TruncateBytes(s, maxLen+maxSecretTail)
		spans := safetext.FindSecrets(s)
		end := min(maxLen, len(s))
		for last := -1; end != last; {
			last = end
			for _, sp := range spans {
				if sp.Start < end && end < sp.End {
					end = sp.End
				}
			}
			if i := strings.IndexFunc(s[end:], unicode.IsSpace); i >= 0 {
				end += i
			} else {
				end = len(s)
			}
		}
		s = s[:end]
	}
	return safetext.TruncateBytes(hideSecrets(s), maxLen)
}

// RedactText masks secrets that free-form text (an upstream error, a driver
// message) can carry: what the platform's secret finder knows, URL userinfo and query strings, key=value pairs for secret-like keys,
// bearer and basic credentials, and long hex or base64 runs. Ordinary
// sentences pass through unchanged. It does not bound length or strip line
// breaks; combine it with SanitizeText before logging.
func RedactText(s string) string {
	s = hideSecrets(s)
	s = urlUserinfoRe.ReplaceAllString(s, "${1}"+redacted+"@")
	s = secretKVRe.ReplaceAllString(s, "${1}"+redacted)
	s = bearerRe.ReplaceAllString(s, "Bearer "+redacted)
	s = basicRe.ReplaceAllStringFunc(s, func(m string) string {
		tok := m[strings.IndexAny(m, " \t")+1:]
		tok = strings.TrimSpace(tok)
		// "basic configuration" is prose; a credential carries a digit or
		// base64 punctuation.
		if strings.ContainsAny(tok, "0123456789+/=") {
			return "Basic " + redacted
		}
		return m
	})
	s = hexRunRe.ReplaceAllString(s, redacted)
	return b64RunRe.ReplaceAllString(s, redacted)
}

// RedactedText is RedactText followed by SanitizeText: the form for logging a
// message that may quote secrets and user input.
func RedactedText(s string) string {
	return SanitizeText(RedactText(s))
}
