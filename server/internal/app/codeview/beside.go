package codeview

import (
	"regexp"
	"strings"

	"github.com/openctemio/openctem/server/pkg/codesecret"
)

// A producer may keep characters of a value beside its mask, or mask one word
// of a phrase, and a value can hold any sign and any space: "P@ss********",
// "********;b1", "correct horse ********". No producer says that a value has no
// space (SecretFacts.Passphrase is about private keys), so a space is never its
// end. What touches a mask is taken for the value: back to the name with its "=",
// ":" and quote, and on to the quote that closes the one behind the name. Without
// a name the whole line in front goes, without such a quote the rest of the line.
// More of the code may be lost then, never less of the value.

var (
	maskRE = regexp.MustCompile(`[*•]{3,}`)
	// opens is a name with what separates it from its value. Without quotes it is
	// the first word of the line, because a phrase can hold "word:" itself, and has
	// five characters or more, so that it is not what a producer kept; a quoted key
	// has three or more and stands anywhere.
	opens = regexp.MustCompile("(?:^\\s*(?:(?:export|set|env|ENV|ARG|const|let|var|val|final|static|public|private|-e|--env|-|#|//)\\s+)*[^\\s=:]{5,}|" +
		"(?:^|[\\s,{])(?:\"[^\"'\\s,]{3,64}\"|'[^\"'\\s,]{3,64}'))\\s*(?::=|=>|={1,3}|:)\\s*[\"'`]?")
	// scheme stands between the name of a login header and its value.
	scheme = regexp.MustCompile("(?i)(authorization[\"']?\\s*[:=]\\s*[\"'`]?(?:bearer|basic|token|digest)\\s+)")
	// closes is a quote and what can follow the end of a value.
	closes = regexp.MustCompile("^[\"'`]\\s*(?:[,;)\\]}#]|//|$)")
	// moreFields is the end of a value in JSON with nothing but other fields behind it.
	moreFields = regexp.MustCompile(`^"(?:\s*,\s*"[^"]*"\s*:\s*(?:"[^"]*"|[A-Za-z0-9.\-]+))+\s*[)\]};,]*\s*$`)
	closing    = regexp.MustCompile("[\"'`)\\]};,]*\\s*$")
	// theHost follows the password in an address.
	theHost = regexp.MustCompile("^@[A-Za-z0-9.\\-]{5,}(?::[0-9]{1,5})?(?:[/?\\s\"'`]|$)")
	// plainLiteral is a quoted word that is no password by its look: a user, a
	// name, an address. Anything else beside a mask may be a second value.
	literal      = regexp.MustCompile("\"[^\"]*\"|'[^']*'|`[^`]*`")
	plainLiteral = regexp.MustCompile(`^.(?:[A-Za-z_. ]*|[A-Za-z0-9+.:]*://.*|[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)+(?::[0-9]+)?).$`)
	publicMark   = regexp.MustCompile("(?:^|[\\s\"'`=:(,])((?:AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|xox[abeprs]-|xapp-|[srp]k_(?:live|test)_|AIza|ya29\\.))$")
)

// wholeValues reports that line has masks and each of them is a whole value:
// between quotes, or from the sign behind its name to the end of it. Another
// literal on the line must be a plain one.
func wholeValues(line string) bool {
	for _, v := range literal.FindAllString(line, -1) {
		if !maskRE.MatchString(v) && !plainLiteral.MatchString(v) {
			return false
		}
	}
	masks := maskRE.FindAllStringIndex(line, -1)
	for _, m := range masks {
		front, rest := line[:m[0]], line[m[1]:]
		if front == "" || line[m[0]:m[1]] != codesecret.Hidden {
			return false
		}
		switch q := front[len(front)-1]; q {
		case '"', '\'', '`':
			if rest == "" || rest[0] != q {
				return false
			}
		case '=', ':', '/', '>':
			if rest != "" && !strings.ContainsAny(rest[:1], "@&<\"'`") {
				return false
			}
		default:
			return false
		}
	}
	return len(masks) > 0
}

// OnlyMasks takes away what stands beside each mask of s. A public beginning
// such as "ghp_" stays. Every mask gets the same length.
func OnlyMasks(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if maskRE.MatchString(line) {
			lines[i] = onlyMasksIn(line)
		}
	}
	return strings.Join(lines, "\n")
}

func onlyMasksIn(line string) string {
	var out strings.Builder
	for {
		at := maskRE.FindStringIndex(line)
		if at == nil {
			out.WriteString(line)
			return out.String()
		}
		front, quote := frontOf(line[:at[0]])
		out.WriteString(front)
		out.WriteString(codesecret.Hidden)
		rest := line[at[1]:]
		if !strings.Contains(line[:at[0]], "://") || !theHost.MatchString(rest) {
			rest = behind(rest, quote)
		}
		line = rest
	}
}

// frontOf returns what of the code in front of a mask stays, and the quote the
// value stands in, if any.
func frontOf(s string) (front, quote string) {
	from := 0
	if all := opens.FindAllStringIndex(s, -1); len(all) > 0 {
		from = all[len(all)-1][1]
	}
	if all := scheme.FindAllStringIndex(s, -1); len(all) > 0 {
		from = max(from, all[len(all)-1][1])
	}
	switch {
	case strings.Trim(s[from:], " \t([{\"'`") == "":
		front = s
	case from == 0: // the indent
		front = s[:len(s)-len(strings.TrimLeft(s, " \t"))]
	default:
		front = s[:from]
	}
	if end := strings.TrimRight(front, " \t"); end != "" && strings.ContainsAny(end[len(end)-1:], "\"'`") {
		quote = end[len(end)-1:]
	}
	if mark := publicMark.FindStringSubmatch(s); len(mark) > 1 && front != s {
		front += mark[1]
	}
	return front, quote
}

// behind returns what of the code behind a mask stays: all of it when it begins
// with the quote that closes the value, otherwise only the signs that close the
// line. A quote closes the value when no other one follows that could: a value can
// hold quotes itself.
func behind(s, quote string) string {
	if quote != "" && strings.HasPrefix(s, quote) && (strings.Count(s, quote) == 1 && closes.MatchString(s) || moreFields.MatchString(s)) {
		return s
	}
	return closing.FindString(s)
}
