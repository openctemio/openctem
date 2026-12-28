package aibundle

import (
	"regexp"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
)

var (
	// sentTag is the tag the note of render names.
	sentTag = regexp.MustCompile(`<(untrusted-[0-9a-f]{32})> block`)
	// sentFact is a field without a block: a value the platform made.
	sentFact = regexp.MustCompile(`(?m)^- ([a-z0-9_]+\.[a-z0-9_]+): (.*)$`)
)

// QuotesIn is Bundle.FindQuote for a bundle of which only its text is left, as
// render wrote it into a worker's job. The tag of the blocks is random and
// taken out of every value, so a value cannot begin another field. A text it
// cannot read holds no quote.
func QuotesIn(text string) func(ref, quote string) (string, bool) {
	values := map[string]string{}
	if m := sentTag.FindStringSubmatch(text); m != nil {
		block := regexp.MustCompile(`(?ms)^- (?:([a-z0-9_]+\.[a-z0-9_]+)|(kb:\d+) \(updated [^)\n]*\)): <` + m[1] + `>(.*?)</` + m[1] + `>`)
		for _, f := range block.FindAllStringSubmatch(text, -1) {
			if f[1] != "" {
				values["bundle:"+f[1]] = f[3]
			} else {
				values[f[2]] = f[3]
			}
		}
		for _, f := range sentFact.FindAllStringSubmatch(block.ReplaceAllString(text, ""), -1) {
			values["bundle:"+f[1]] = f[2]
		}
	}
	return func(ref, quote string) (string, bool) { return quoteIn(values[ref], quote) }
}

func quoteIn(value, quote string) (string, bool) {
	start, end, ok := aidom.FindQuote(value, quote)
	if !ok {
		return "", false
	}
	return value[start:end], true
}
