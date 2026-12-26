package aibundle

import (
	"fmt"
	"strings"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// SupportsLowering reports whether an AI's opinion that lowers a finding
// (false positive, a lower severity) rests on evidence the platform or a tool
// made, and not only on free text that came with the finding. That text can
// say anything, so it never argues its own finding away, in whatever words.
//
// One item must quote, whole, the code location (finding.file), or, for a
// severity, the platform's answer that the finding is not reachable from the
// internet (finding.internet_accessible). "Not known" is no evidence. reach is
// the answer as it is now, from InternetReach. The quote is compared with the
// finding itself, so ev holds real values (unmasked); a worker's result is checked the same way.
func SupportsLowering(f *vulnerability.Finding, reach vulnerability.InternetReach, ev []aidom.Evidence, severity bool) bool {
	if f == nil {
		return false
	}
	path := vulnerability.DisplayPath(f.FilePath())
	whole := func(value, quote string) bool {
		start, end, ok := aidom.FindQuote(value, quote)
		return ok && value != "" && strings.TrimSpace(value[start:end]) == strings.TrimSpace(value)
	}
	for _, e := range ev {
		switch strings.TrimPrefix(strings.TrimSpace(e.Ref), "bundle:") {
		case "finding.file":
			if path != "" && (whole(path, e.Quote) || whole(fmt.Sprintf("%s:%d", path, f.StartLine()), e.Quote)) {
				return true
			}
		case "finding.internet_accessible":
			if severity && reach.State == vulnerability.InternetNotReachable && whole(reach.String(), e.Quote) {
				return true
			}
		}
	}
	return false
}

// Why a severity below the finding's own is a person's decision.
const (
	PersonKnownExploited    = "known_exploited"
	PersonInternetReachable = "internet_reachable"
)

// PersonDecides says why a proposed severity is a person's decision: it is below
// the finding's own although the finding is known to be exploited or can be reached
// from the internet. nil: there is no such reason.
func PersonDecides(f *vulnerability.Finding, reach vulnerability.InternetReach, proposed vulnerability.Severity) []string {
	if f == nil || !vulnerability.IsSeverityDowngrade(f.Severity(), proposed) {
		return nil
	}
	var why []string
	if f.IsInKEV() {
		why = append(why, PersonKnownExploited)
	}
	if reach.State == vulnerability.InternetReachable {
		why = append(why, PersonInternetReachable)
	}
	return why
}

// PersonDecidesWords is the reason of PersonDecides in words; "" for none.
func PersonDecidesWords(why []string) string {
	words := make([]string, 0, len(why))
	for _, w := range why {
		switch w {
		case PersonKnownExploited:
			words = append(words, "the vulnerability is known to be exploited")
		case PersonInternetReachable:
			words = append(words, "the finding can be reached from the internet")
		}
	}
	return strings.Join(words, " and ")
}
