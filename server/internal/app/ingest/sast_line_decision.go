package ingest

// Decisions on code findings and results without code
// (docs/architecture/deduplication.md, "Decisions and results without code").
//
// A finding whose reports carried no code is keyed on its line. When a later
// report carries the code the finding is re-keyed on it, and the line stays a
// former key. A line says little about which problem stands there, so a
// decision made by a person crosses between the two only when there is no
// doubt; otherwise the result becomes a finding of its own, open, with a
// timeline entry that names the decided one.

import (
	"context"
	"fmt"
	"slices"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// decidedKeyReader reads the decided findings a line key leads to (the
// postgres finding repository). Optional, like fingerprintAliasResolver.
type decidedKeyReader interface {
	fingerprintAliasResolver
	DecidedSASTKeys(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]vulnerability.DecidedSASTKey, error)
}

// separateFindingLinker writes the timeline entries of a separate finding.
type separateFindingLinker interface {
	LinkSeparateFindings(ctx context.Context, tenantID shared.ID, pairs []vulnerability.SeparateFinding) error
}

// lineCandidate is one result as the line rule sees it.
type lineCandidate struct {
	finding  *ctis.Finding
	identity *vulnerability.IdentityKey
	// v1 is the item's version-1 key, formers its other former keys.
	v1      string
	formers []string
}

// lineKeyed reports whether the result is keyed on its line: a code result
// sent without its code.
func (c lineCandidate) lineKeyed() bool {
	return c.sast() && c.identity.Field("snippet") == "" && c.identity.Field("line") != ""
}

func (c lineCandidate) sast() bool {
	return c.identity != nil && c.identity.Kind == vulnerability.IdentityKindSAST
}

// keys are the keys through which the result could reach a decided finding.
func (c lineCandidate) keys() []string {
	if !c.lineKeyed() {
		return c.formers
	}
	out := c.identity.KeyForms()
	if c.v1 != "" {
		out = append(out, c.v1)
	}
	return out
}

// separation says that a result must not take over a decision.
type separation struct {
	// decided is the current key of the decided finding.
	decided string
	// keys are the item's former keys that lead to it: not to be adopted.
	keys []string
}

// separateFromDecisions returns, by item index, the results that must become
// (or stay) findings of their own although one of their keys leads to a
// decided finding:
//   - a result without code whose line is a former key of a decided finding
//     that is keyed on its code: the code may have moved, and something else
//     may stand on the line now; and
//   - a result with code on the line of a decided finding stored without code,
//     unless it is certain which is which: the report is complete and the rule
//     has exactly one result in the file and exactly one stored finding there.
//
// A lookup failure is an error: following the key could hide a new problem.
func separateFromDecisions(ctx context.Context, p *FindingProcessor, tenantID shared.ID, report *ctis.Report, complete bool,
	items []lineCandidate) (map[int]separation, error) {
	reader, ok := p.repo.(decidedKeyReader)
	if !ok {
		return nil, nil
	}
	var keys []string
	for _, it := range items {
		if it.sast() {
			keys = append(keys, it.keys()...)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	aliases, err := reader.ResolveFingerprintAliases(ctx, tenantID, keys)
	if err != nil {
		return nil, err
	}
	for _, current := range aliases {
		keys = append(keys, current)
	}
	decided, err := reader.DecidedSASTKeys(ctx, tenantID, keys)
	if err != nil {
		return nil, err
	}
	if len(decided) == 0 {
		return nil, nil
	}
	results := resultsPerRuleAndFile(report)
	out := map[int]separation{}
	for i, it := range items {
		if !it.sast() {
			continue
		}
		var s separation
		for _, k := range it.keys() {
			current, isAlias := aliases[k]
			if it.lineKeyed() {
				if isAlias && decided[current].CodeKeyed {
					s.decided, s.keys = current, append(s.keys, k)
				}
				continue
			}
			d, held := decided[k]
			if !held || d.CodeKeyed || (complete && d.LineSiblings == 1 && results[ruleAndFile(it.finding)] == 1) {
				continue
			}
			s.decided, s.keys = k, append(s.keys, k)
		}
		if s.decided != "" {
			out[i] = s
		}
	}
	return out, nil
}

// completeCodeReport reports whether the results in hand are all the results
// of a finished full scan of the default branch. A report that arrives in
// parts (segments, protocol v2) is processed part by part and never counts, and
// neither does one of which a finding was refused.
func completeCodeReport(report *ctis.Report, segments bool, output *Output) bool {
	if seg := report.Metadata.Segment; segments || (seg != nil && seg.Count > 1) {
		return false
	}
	return output.FindingsSkipped == 0 && twinGuardCoverage(report) == ctis.CoverageFull && reportTargetsDone(report.Metadata)
}

func ruleAndFile(f *ctis.Finding) [2]string {
	return [2]string{f.RuleID, vulnerability.NormalizeRepoPath(locationPath(f))}
}

// resultsPerRuleAndFile counts every result the report lists, stored or not.
func resultsPerRuleAndFile(report *ctis.Report) map[[2]string]int {
	out := make(map[[2]string]int, len(report.Findings))
	for i := range report.Findings {
		out[ruleAndFile(&report.Findings[i])]++
	}
	return out
}

// withoutKeys returns keys without those in drop, as a new slice.
func withoutKeys(keys, drop []string) []string {
	return slices.DeleteFunc(slices.Clone(keys), func(k string) bool { return slices.Contains(drop, k) })
}

// linkSeparateFindings records on both timelines that a created finding was
// kept apart from a decided one. Best effort: the finding is already open.
func (p *FindingProcessor) linkSeparateFindings(ctx context.Context, tenantID shared.ID, created []*vulnerability.Finding, decidedOf map[string]string) {
	linker, ok := p.repo.(separateFindingLinker)
	if !ok || len(decidedOf) == 0 {
		return
	}
	var pairs []vulnerability.SeparateFinding
	for _, f := range created {
		if fp := decidedOf[f.Fingerprint()]; fp != "" {
			pairs = append(pairs, vulnerability.SeparateFinding{FindingID: f.ID(), DecidedFingerprint: fp})
		}
	}
	if err := linker.LinkSeparateFindings(ctx, tenantID, pairs); err != nil {
		p.logger.Warn("failed to link a new finding to the decided one", "error", err, "count", len(pairs))
	}
}

// withoutDecidedLineKeys removes, from former keys resolved to their finding's
// current key, those of a decided finding keyed on its code. Ingest does not
// let a result without code reach that finding, so its former keys must not be
// reported as known: the sender would leave the result out.
func (p *FindingProcessor) withoutDecidedLineKeys(ctx context.Context, tenantID shared.ID, aliases map[string]string) error {
	reader, ok := p.repo.(decidedKeyReader)
	if !ok || len(aliases) == 0 {
		return nil
	}
	current := make([]string, 0, len(aliases))
	for _, fp := range aliases {
		current = append(current, fp)
	}
	decided, err := reader.DecidedSASTKeys(ctx, tenantID, current)
	if err != nil {
		return fmt.Errorf("check decided findings: %w", err)
	}
	for alias, fp := range aliases {
		if decided[fp].CodeKeyed {
			delete(aliases, alias)
		}
	}
	return nil
}
