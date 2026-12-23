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
	"errors"
	"fmt"
	"slices"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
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
	assetID  shared.ID
	branchID *shared.ID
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
//     unless nothing speaks against them being one: the rule has exactly one
//     result in the file and exactly one stored finding there, and the report
//     shows whole files (showsWholeFiles) of the same branch (sameBranch).
//
// It reads the database only for results one of whose former keys a stored
// finding holds: an upload without such results costs nothing.
type lineRule struct {
	reader   decidedKeyReader
	branches defaultBranchReader
	tenantID shared.ID
	whole    bool
	branch   *ctis.BranchInfo
	items    []lineCandidate
	results  map[[2]string]int
	// decided is, by item index, the current key of the decided finding the
	// result must not take over.
	decided map[int]string
	// defaults is, by asset, the stored default branch ("" for none).
	defaults map[shared.ID]string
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
	r := &lineRule{reader: reader, tenantID: tenantID, whole: output.FindingsSkipped+output.FindingsLost == 0 && showsWholeFiles(report, output.origin),
		branch: report.Metadata.Branch, items: items, results: resultsPerRuleAndFile(report), decided: map[int]string{}, defaults: map[shared.ID]string{}}
	if p.branchRepo != nil {
		r.branches = p.branchRepo
	}
	return r
}

// defaultBranchReader reads a repository's stored default branch.
type defaultBranchReader interface {
	GetDefaultBranch(ctx context.Context, repositoryID shared.ID) (*branch.Branch, error)
}

// sameBranch reports whether a finding on that branch may be judged by this
// report: one of the repository's stored default branch, or, while none is
// stored, one that says it is of the default branch or is of the branch the
// finding was found on (a sensor that runs a command does not say which branch
// is the default).
func (r *lineRule) sameBranch(ctx context.Context, it lineCandidate, decidedOn string) (bool, error) {
	if r.branch == nil {
		return true, nil
	}
	def, ok := r.defaults[it.assetID]
	if !ok && r.branches != nil {
		b, err := r.branches.GetDefaultBranch(ctx, it.assetID)
		if err != nil && !errors.Is(err, shared.ErrNotFound) {
			return false, fmt.Errorf("read the default branch: %w", err)
		}
		if err == nil && b != nil {
			def = b.ID().String()
		}
		r.defaults[it.assetID] = def
	}
	on := ""
	if it.branchID != nil {
		on = it.branchID.String()
	}
	if def != "" {
		return on == def, nil
	}
	return r.branch.IsDefaultBranch || (on != "" && on == decidedOn), nil
}

// certain reports whether a result with code is the finding d stored without
// it, as far as the report shows.
func (r *lineRule) certain(ctx context.Context, it lineCandidate, d vulnerability.DecidedSASTKey) (bool, error) {
	if !r.whole || d.LineSiblings != 1 || r.results[ruleAndFile(it.finding)] != 1 {
		return false, nil
	}
	return r.sameBranch(ctx, it, d.BranchID)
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
		if !ok || it.lineKeyed() != d.CodeKeyed {
			continue
		}
		if !d.CodeKeyed {
			same, err := r.certain(ctx, it, d)
			if err != nil {
				r.err = err
				return nil
			}
			if same {
				continue
			}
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

// reportOrigin is what ingest knows about how a report was made.
type reportOrigin struct {
	// part: it may be one part of a larger report (a protocol v2 segment), or
	// it is a late one, which never decides anything.
	part bool
	// sensor: sent by a sensor.
	sensor bool
	// sensorScan: a sensor's own scan, sent in one piece.
	sensorScan bool
	// ciRun: uploaded by a CI run.
	ciRun bool
}

func reportOriginOf(opts Options, kind BindingKind) reportOrigin {
	return reportOrigin{
		part:       (opts.DeferAutoResolve && !opts.WholeReport) || kind == BindingLate,
		sensor:     opts.WholeReport || opts.Route == sensorRouteV1,
		sensorScan: opts.WholeReport && (kind == BindingCommand || kind == BindingUnsolicited),
		ciRun:      kind == BindingCIRun,
	}
}

// showsWholeFiles reports whether the report shows every result of a file it
// has results for. It does not when it lists only what a change added, is one
// part of several or has a target that was not finished. A partial one does
// only when it is a sensor's own scan: a sensor calls every scan of a
// repository partial, because it cannot tell that the checkout was the whole
// repository, but it scans whole files. A file somebody imports may be a scan
// of a change. A CI job knows what it scanned, so it has to say full: partial
// is also what an older runner calls a scan of a change. A sensor or a CI job
// that does not say what it covered may have scanned a change only.
func showsWholeFiles(report *ctis.Report, from reportOrigin) bool {
	md := report.Metadata
	if from.part || (md.Segment != nil && md.Segment.Count > 1) || !reportTargetsDone(md) {
		return false
	}
	switch md.CoverageType {
	case ctis.CoverageFull:
		return true
	case ctis.CoveragePartial:
		return from.sensorScan
	case "":
		return !from.ciRun && !from.sensor
	}
	return false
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
