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
}

func (c lineCandidate) sast() bool {
	return c.identity != nil && c.identity.Kind == vulnerability.IdentityKindSAST
}

// lineKeyed reports whether the result is keyed on its line: a code result
// sent without its code.
func (c lineCandidate) lineKeyed() bool {
	return c.sast() && c.identity.Field("snippet") == "" && c.identity.Field("line") != ""
}

// lineRule decides, for one batch, which results must become (or stay)
// findings of their own although one of their former keys leads to a decided
// finding:
//   - a result without code whose line is a former key of a decided finding
//     that is keyed on its code: the code may have moved, and something else
//     may stand on the line now; and
//   - a result with code on the line of a decided finding stored without code,
//     unless it is certain which is which: the report is complete and the rule
//     has exactly one result in the file and exactly one stored finding there.
//
// It reads the database only for results one of whose former keys a stored
// finding holds: an upload without such results costs nothing.
type lineRule struct {
	reader   decidedKeyReader
	tenantID shared.ID
	complete bool
	items    []lineCandidate
	results  map[[2]string]int
	// decided is, by item index, the current key of the decided finding the
	// result must not take over.
	decided map[int]string
	// err is a failed lookup. Following the key could hide a new problem, so
	// the caller stores nothing and the report runs again.
	err error
}

// heldKey is a stored finding's current key that one of an item's former keys
// leads to.
type heldKey struct {
	item    int
	current string
}

// newLineRule returns nil when the batch has no code result or the repository
// cannot read decisions (tests, mocks); a nil rule refuses nothing.
func newLineRule(p *FindingProcessor, tenantID shared.ID, report *ctis.Report, output *Output, items []lineCandidate) *lineRule {
	reader, ok := p.repo.(decidedKeyReader)
	if !ok || !slices.ContainsFunc(items, lineCandidate.sast) {
		return nil
	}
	return &lineRule{reader: reader, tenantID: tenantID, complete: completeCodeReport(report, output), items: items,
		results: resultsPerRuleAndFile(report), decided: map[int]string{}}
}

// failed is the lookup error of the batch, if any.
func (r *lineRule) failed() error {
	if r == nil {
		return nil
	}
	return r.err
}

// refuse returns those of held whose item must not take the finding over.
func (r *lineRule) refuse(ctx context.Context, held []heldKey) map[heldKey]bool {
	if r == nil || r.err != nil {
		return nil
	}
	held = slices.DeleteFunc(held, func(h heldKey) bool { return !r.items[h.item].sast() })
	if len(held) == 0 {
		return nil
	}
	keys := make([]string, len(held))
	for i, h := range held {
		keys[i] = h.current
	}
	decided, err := r.reader.DecidedSASTKeys(ctx, r.tenantID, keys)
	if err != nil {
		r.err = err
		return nil
	}
	out := map[heldKey]bool{}
	for _, h := range held {
		d, ok := decided[h.current]
		it := r.items[h.item]
		switch {
		case !ok:
			continue
		case it.lineKeyed():
			if !d.CodeKeyed {
				continue
			}
		case d.CodeKeyed || (r.complete && d.LineSiblings == 1 && r.results[ruleAndFile(it.finding)] == 1):
			continue
		}
		out[h] = true
		r.decided[h.item] = h.current
	}
	return out
}

// dropAliases removes from aliases (former key to current key) those a result
// without code must not follow. keyOf is the key of an item.
func (r *lineRule) dropAliases(ctx context.Context, aliases map[string]string, keyOf func(item int) string) {
	if r == nil || len(aliases) == 0 {
		return
	}
	var held []heldKey
	for i, it := range r.items {
		if current, ok := aliases[keyOf(i)]; ok && it.lineKeyed() {
			held = append(held, heldKey{item: i, current: current})
		}
	}
	for h := range r.refuse(ctx, held) {
		delete(aliases, keyOf(h.item))
	}
}

// decidedByKey is decided by the key the separate finding is stored under.
func (r *lineRule) decidedByKey(keyOf func(item int) string) map[string]string {
	if r == nil {
		return nil
	}
	out := make(map[string]string, len(r.decided))
	for i, fp := range r.decided {
		out[keyOf(i)] = fp
	}
	return out
}

// completeCodeReport reports whether the results in hand are all the results
// the scan has for a file. A report that says it is partial or lists a change
// only, one of another branch than the default, one with an unfinished target
// or a refused finding is not; neither is one that arrives in parts (segments,
// protocol v2), which is processed part by part. A report that does not state
// its coverage counts: only a change scan leaves results of a file out, and it
// says so.
func completeCodeReport(report *ctis.Report, output *Output) bool {
	md := report.Metadata
	if output.partOfReport || (md.Segment != nil && md.Segment.Count > 1) {
		return false
	}
	if md.Branch != nil && !md.Branch.IsDefaultBranch {
		return false
	}
	return output.FindingsSkipped == 0 && (md.CoverageType == ctis.CoverageFull || md.CoverageType == "") && reportTargetsDone(md)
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
