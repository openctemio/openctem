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
// severity, that the finding is not reachable from the internet
// (finding.internet_accessible). It is compared with the finding itself, so ev
// holds real values (unmasked); a worker's result is checked the same way.
func SupportsLowering(f *vulnerability.Finding, ev []aidom.Evidence, severity bool) bool {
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
			if severity && !f.IsInternetAccessible() && whole("false", e.Quote) {
				return true
			}
		}
	}
	return false
}
