package ingest

import (
	"maps"
	"unicode/utf8"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Values longer than their column (docs/architecture/deduplication.md, "Long
// values"). Such a value used to fail the insert, and the finding was lost.
// Now the finding is stored, the complete value is kept in its source data (up
// to vulnerability.MaxInteropSourceExtraValue characters, cut with a mark) and
// the receipt counts it, and counts apart where the complete value was not kept.
//
// A value that names something (the rule, the tool, a correlation) ends in a
// hash of the complete one, so two long names never become one. A link is left
// empty instead: a shortened link is a broken one.

// Column widths, in characters.
const (
	maxToolNameLen       = 100
	maxToolVersionLen    = 50
	maxRuleIDLen         = 255
	maxCorrelationIDLen  = 100
	maxHostedViewerLen   = 2000
	maxBranchNameLen     = 255
	maxCommitLen         = 64
	maxASVSControlIDLen  = 50
	maxASVSSectionLen    = 200
	maxCVSSVectorLen     = 255
	completeValuePrefix  = vulnerability.CompleteValuePrefix
	completeAddressHash  = completeValuePrefix + "location.path.sha256"
	completeRuleID       = completeValuePrefix + "rule_id"
	completeCorrelation  = completeValuePrefix + "correlation_id"
	completeHostedViewer = completeValuePrefix + "hosted_viewer_uri"
	completeResourceName = completeValuePrefix + "misconfiguration.resource_name"
)

// shortenLongValues makes every value of the report fit where it is stored,
// in place, and returns how many findings were affected by outcome code. It
// runs after the secrets were masked (the source data gets the masked value)
// and before anything is keyed, so a shortened rule id is the rule id
// everywhere.
func shortenLongValues(report *ctis.Report) map[string]int {
	if report == nil {
		return nil
	}
	if t := report.Tool; t != nil {
		t.Name = vulnerability.ShortenHashed(t.Name, maxToolNameLen)
		t.Version = (&textCapper{}).str(t.Version, maxToolVersionLen)
	}
	if b := report.Metadata.Branch; b != nil {
		b.Name = vulnerability.ShortenHashed(b.Name, maxBranchNameLen)
		b.CommitSHA = (&textCapper{}).str(b.CommitSHA, maxCommitLen)
	}
	out := map[string]int{}
	for i := range report.Findings {
		address, other, lost := shortenFindingValues(&report.Findings[i])
		if lost {
			out[ingestreceipt.OutcomeCompleteNotKept]++
		}
		if address {
			out[ingestreceipt.OutcomeAddressShortened]++
		}
		if other {
			out[ingestreceipt.OutcomeValueShortened]++
		}
	}
	return out
}

// shortenFindingValues does it for one finding. The address stays complete
// here: the identity is made from it, and StoredPath shortens it when stored.
// lost: a complete value was itself too long for the source data.
func shortenFindingValues(f *ctis.Finding) (address, other, lost bool) {
	complete := map[string]string{}
	if l := f.Location; l != nil {
		if stored := vulnerability.StoredPath(l.Path); stored != l.Path {
			address, lost = true, true
			complete[completeAddressHash] = vulnerability.HashText(l.Path)
		}
		l.Branch = vulnerability.ShortenHashed(l.Branch, maxBranchNameLen)
		if l.Commit != nil {
			l.Commit.SHA = (&textCapper{}).str(l.Commit.SHA, maxCommitLen)
		}
	}
	if s := vulnerability.ShortenHashed(f.RuleID, maxRuleIDLen); s != f.RuleID {
		complete[completeRuleID], f.RuleID, other = f.RuleID, s, true
	}
	if s := vulnerability.ShortenHashed(f.CorrelationID, maxCorrelationIDLen); s != f.CorrelationID {
		complete[completeCorrelation], f.CorrelationID, other = f.CorrelationID, s, true
	}
	if utf8.RuneCountInString(f.HostedViewerURI) > maxHostedViewerLen {
		complete[completeHostedViewer], f.HostedViewerURI, other = f.HostedViewerURI, "", true
	}
	if m := f.Misconfiguration; m != nil && utf8.RuneCountInString(m.ResourceName) > vulnerability.MaxResourceNameLen {
		// Keyed on the complete name, shortened by the column's writer.
		complete[completeResourceName], other = m.ResourceName, true
	}
	if len(complete) > 0 {
		extra := maps.Clone(f.SourceExtra)
		if extra == nil {
			extra = make(map[string]string, len(complete))
		}
		for k, v := range complete {
			kept := (&textCapper{}).str(v, vulnerability.MaxInteropSourceExtraValue)
			lost = lost || kept != v
			extra[k] = kept
		}
		f.SourceExtra = extra
	}
	return address, other, lost
}
