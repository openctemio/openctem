package findingimport

import (
	"strconv"
	"strings"
)

// leftOutSummary is the end of the importer's one message for the assets it
// found invalid and dropped ("N asset(s) left out: not valid CTIS").
const leftOutSummary = " asset(s) left out: not valid CTIS"

// assetsLeftOut counts the assets of one file that were not stored: those the
// parser dropped, read from its messages, and those the ingest did not add.
// The parser keeps a bounded list of messages, so a file with more problems
// than the list holds is counted from what the list holds.
func assetsLeftOut(fr FileResult) int {
	n := 0
	one := map[string]bool{}
	for _, is := range fr.Issues {
		if head, _, ok := strings.Cut(is.Message, leftOutSummary); ok {
			if c, err := strconv.Atoi(head); err == nil {
				n += c
			}
			continue
		}
		// One message per asset, repeated for each record that names it.
		if (strings.HasPrefix(is.Message, "asset ") && strings.Contains(is.Message, " left out: ")) ||
			(strings.HasPrefix(is.Message, "asset without an id ") && strings.HasSuffix(is.Message, ": left out")) {
			one[is.Message] = true
		}
	}
	n += len(one)
	if o := fr.Ingest; o != nil {
		n += o.AssetsSkippedExcluded + o.AssetsSkippedOutOfScope + o.AssetsOverCap + o.AssetsOverLimit
	}
	return n
}
