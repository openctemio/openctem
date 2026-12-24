package safetext

import (
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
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
	pemOpenRE  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:[ \t]*\r?\n?(?:[A-Za-z0-9+/=:\- \t,]*\r?\n)*[A-Za-z0-9+/=]*)?`)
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

// secretKeyRE matches the `key =` / `key:` in front of a value, where the key
// names a secret. A quoted key (a JSON body: `"password": "x"`), one in a JSON
// text inside another (`\"password\": \"x\"`) and a query parameter
// (`access_token=x`) count too.
var secretKeyRE = regexp.MustCompile(
	`(?i)\b(?:api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|(?:access|refresh|id|auth)[_-]?token|secret|password|passwd|pwd|token|auth)\b\\?["']?\s*[:=]\s*`,
)

// minAssigned is the length from which the value of a secret key is masked.
const minAssigned = 4

// maxQuoted bounds the search for a closing quote, so a text full of open ones
// is still read in one go.
const maxQuoted = 4096

// bearerRE matches an Authorization header value (any of the token schemes,
// a quoted JSON member too) or a "Bearer <token>". The placeholder is a
// token too, so a second pass leaves masked text as it is.
var bearerRE = regexp.MustCompile(`(?i)\b(authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token|negotiate|ntlm)?\s*|bearer\s+)(\[REDACTED\]|[A-Za-z0-9\-._~+/]{8,}=*)`)

// urlPasswordRE matches a URL with credentials, scheme://[user]:password@host.
// The user may be empty (redis://:secret@host). The password is everything up
// to the last "@" before the next slash, white space, quote or angle bracket,
// so a password with "@", "[" or "]" in it is masked whole. The scheme, the
// user and the "@" stay; the password goes.
//
// Limits: a password with a "/" in it is not recognized (the URL ends at the
// slash) and stays readable. A URL with a port and no credentials, and a user
// without a password, do not match.
var urlPasswordRE = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://[^\s/:@'"<>]*:)[^\s/'"<>]+@`)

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

// RedactSecrets removes secret material from text before it leaves the
// platform for a third-party system (Jira, GitHub issues). It is the one
// redactor every ticket provider uses. Private key blocks are removed whole
// (header, body and footer), so no line of the key survives. It replaces
// exactly what FindSecrets finds.
func RedactSecrets(text string) string {
	spans := FindSecrets(text)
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
func FindSecrets(text string) []SecretSpan {
	if text == "" {
		return nil
	}
	spans := find(text)
	if strings.ContainsFunc(text, isHidden) {
		seen, back := withoutHidden(text)
		for _, s := range find(seen) {
			spans = append(spans, SecretSpan{Start: back.position(s.Start), End: back.position(s.End-1) + 1, Kind: s.Kind})
		}
	}
	return joinSpans(spans)
}

// find searches text as it is written.
func find(text string) []SecretSpan {
	var out []SecretSpan
	add := func(re *regexp.Regexp, kind string, group int) {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			if s, e := m[2*group], m[2*group+1]; s >= 0 && e > s {
				out = append(out, SecretSpan{Start: s, End: e, Kind: kind})
			}
		}
	}
	add(pemBlockRE, "private_key", 0)
	// An open block is one without a footer: behind a footer it would take the
	// text that follows.
	blocks := len(out)
	add(pemOpenRE, "private_key", 0)
	out = append(out[:blocks:blocks], notStartingIn(out[blocks:], out[:blocks])...)
	cookies := findCookies(text)
	out = append(out, cookies...)
	add(bearerRE, "authorization", 2)
	// The cookie reader knows where the value of a cookie named "token" ends;
	// an assignment would take the ";" behind it too.
	out = append(out, notStartingIn(findAssigned(text), cookies)...)
	for _, m := range urlPasswordRE.FindAllStringSubmatchIndex(text, -1) {
		if m[3] < m[1]-1 {
			out = append(out, SecretSpan{Start: m[3], End: m[1] - 1, Kind: "url_password"})
		}
	}
	for i, re := range secretShapes {
		add(re, shapeKinds[i], 0)
	}
	// Text already masked is not a secret: masked text reports nothing.
	kept := out[:0]
	for _, s := range out {
		if text[s.Start:s.End] != RedactionPlaceholder {
			kept = append(kept, s)
		}
	}
	return kept
}

// findAssigned finds the values of keys that name a secret. A quoted value
// reaches to the same quote on its line, spaces included; without a closing
// quote, or without quotes, it ends at the first space or quote.
func findAssigned(text string) []SecretSpan {
	var out []SecretSpan
	for _, m := range secretKeyRE.FindAllStringIndex(text, -1) {
		start := m[1]
		end := -1
		if q, size := quoteAt(text, start); size > 0 {
			start += size
			end = closingQuote(text, start, lineEnd(text, start, min(len(text), start+maxQuoted)), q)
		}
		if end < 0 || utf8.RuneCountInString(text[start:end]) < minAssigned {
			end = len(text)
			if i := strings.IndexFunc(text[start:], endsWord); i >= 0 {
				end = start + i
			}
		}
		if utf8.RuneCountInString(text[start:end]) >= minAssigned {
			out = append(out, SecretSpan{Start: start, End: end, Kind: "credential"})
		}
	}
	return out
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
		if s.Kind == "private_key" {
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
