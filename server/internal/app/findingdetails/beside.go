package findingdetails

import (
	"regexp"
	"strings"

	"github.com/openctemio/openctem/server/pkg/codesecret"
)

// A producer may keep the first or the last characters of a value beside its
// mask, and a value can hold any sign: "P@ss********", "********;b1". So what
// touches a mask is taken for the value, back to the name and the "=", ":" or
// quote in front of it, and on to the quote or the space behind it. Without
// such a beginning the whole line in front goes. More of the code may be lost
// then, never less of the value.

// maxKept is more than producers keep of a value, four characters. What is
// longer than that in front of a mask can be told from kept characters.
const maxKept = 8

var (
	maskRE = regexp.MustCompile(`[*•]{3,}`)
	// opens is a name with what separates it from its value: a word of five
	// characters or more at the start of the line or behind a space, so that it
	// is not itself what a producer kept, or a quoted key of three or more.
	opens = regexp.MustCompile("(?i)(?:(?:^|\\s)[^\\s=:]{5,}|(?:^|[\\s,{])(?:\"[^\"'\\s,]{3,64}\"|'[^\"'\\s,]{3,64}'))\\s*(?::=|=>|={1,3}|:)\\s*[\"'`]?(?:(?:bearer|basic|token|digest)\\s+)?")
	// ownText: the mask is a word or a quoted text of its own. A quote behind a
	// letter or a number, with signs between, can be a kept character too.
	ownText       = regexp.MustCompile("(?:[^\\pL\\pN]{2}[\\s(\\[{,][\"'`]|\\s)$")
	nothingBehind = regexp.MustCompile("^[\"'`)\\]};,]*(?:\\s|$)|^[\"'`]\\s*[,;:)\\]}]")
	closing       = regexp.MustCompile("[\"'`)\\]};,]*\\s*$")
	// theHost follows the password in an address.
	theHost    = regexp.MustCompile("^@[A-Za-z0-9.\\-]{5,}(?::[0-9]{1,5})?(?:[/?\\s\"'`]|$)")
	publicMark = regexp.MustCompile("(?:^|[\\s\"'`=:(,])((?:AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|xox[abeprs]-|xapp-|[srp]k_(?:live|test)_|AIza|ya29\\.))$")
)

// onlyMasks takes away what stands beside each mask of s. A public beginning
// such as "ghp_" stays. Every mask gets the same length.
func onlyMasks(s string) string {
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
			rest = behind(rest, quote, line[:at[0]])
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
	kept := s[from:]
	mark := publicMark.FindStringSubmatch(s)
	switch {
	case strings.Trim(kept, " \t([{\"'`") == "",
		len(kept) > maxKept && ownText.MatchString(kept),
		len(mark) > 1 && (kept == mark[1] || len(kept) > maxKept):
		front = s
	case from == 0: // the indent
		front = s[:len(s)-len(strings.TrimLeft(s, " \t"))]
	default:
		front = s[:from]
	}
	if end := strings.TrimRight(front, " \t"); end != "" && strings.ContainsAny(end[len(end)-1:], "\"'`") {
		quote = end[len(end)-1:]
	}
	return front, quote
}

// behind returns what of the code behind a mask stays: all of it when it begins
// with what closes the value and is too long for kept characters, otherwise
// only the signs that close the line.
func behind(s, quote, front string) string {
	closed := nothingBehind.MatchString(s)
	if quote != "" { // the other quotes on the line belong together in pairs
		closed = closed && strings.HasPrefix(s, quote) && strings.Count(s, quote)%2 == 1
	} else if s != "" && strings.ContainsAny(s[:1], "\"'`") { // it closes one in front
		closed = closed && strings.Count(front, s[:1])%2 == 1 && strings.Count(s, s[:1])%2 == 1
	}
	if closed && len(s) > maxKept {
		return s
	}
	return closing.FindString(s)
}
