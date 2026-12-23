package ingest

// Decisions on code findings and results without code
// (docs/architecture/deduplication.md, "Decisions and results without code").
//
// A finding whose reports carried no code is keyed on its line. When a later
// report carries the code the finding is re-keyed on it, and the line stays a
// former key. A line says little about which problem stands there, so a
// decision made by a person never moves to code it was not made on, and never
// comes back from the code to the line: the result becomes a finding of its
// own, open, with a timeline entry that names the decided one.

import (
	"context"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// decidedKeyReader reads the decided findings a line key leads to (the
// postgres finding repository). Optional, like fingerprintAliasResolver.
type decidedKeyReader interface {
	fingerprintAliasResolver
	// DecidedCode returns, for each fingerprint that is the current key of a
	// decided code finding, the hash of the code the finding is keyed on, ""
	// for one keyed on its line.
	DecidedCode(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]string, error)
}

// separateFindingLinker writes the timeline entries of a separate finding.
type separateFindingLinker interface {
	LinkSeparateFindings(ctx context.Context, tenantID shared.ID, pairs []vulnerability.SeparateFinding) error
}

// lineCandidate is one result as the line rule sees it.
type lineCandidate struct {
	identity *vulnerability.IdentityKey
}

// code is the hash of the code the result is keyed on, "" when it has none.
func (c lineCandidate) code() string { return c.identity.Field("snippet") }

func (c lineCandidate) sast() bool {
	return c.identity != nil && c.identity.Kind == vulnerability.IdentityKindSAST
}

// lineKeyed reports whether the result is keyed on its line: a code result
// sent without its code.
func (c lineCandidate) lineKeyed() bool {
	return c.sast() && c.code() == "" && c.identity.Field("line") != ""
}

// lineRule decides, for one batch, which results must become (or stay)
// findings of their own although one of their former keys leads to a decided
// finding:
//   - a result without code whose line is a former key of a decided finding
//     that is keyed on its code: the code may have moved, and something else
//     may stand on the line now;
//   - a result with code on the line of a decided finding stored without code:
//     nobody can tell whether the decision was made on this code; and
//   - a result with other code than the decided finding: the oldest keys name
//     the line and not the code, so one can lead to it.
//
// It reads the database only for results one of whose former keys a stored
// finding holds: an upload without such results costs nothing.
type lineRule struct {
	reader   decidedKeyReader
	tenantID shared.ID
	items    []lineCandidate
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
func newLineRule(p *FindingProcessor, tenantID shared.ID, items []lineCandidate) *lineRule {
	reader, ok := p.repo.(decidedKeyReader)
	if !ok || !slices.ContainsFunc(items, lineCandidate.sast) {
		return nil
	}
	return &lineRule{reader: reader, tenantID: tenantID, items: items, decided: map[int]string{}}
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
	decided, err := r.reader.DecidedCode(ctx, r.tenantID, keys)
	if err != nil {
		r.err = err
		return nil
	}
	out := map[heldKey]bool{}
	for _, h := range held {
		if code, ok := decided[h.current]; !ok || r.items[h.item].code() == code {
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
	decided, err := reader.DecidedCode(ctx, tenantID, current)
	if err != nil {
		return fmt.Errorf("check decided findings: %w", err)
	}
	for alias, fp := range aliases {
		if decided[fp] != "" {
			delete(aliases, alias)
		}
	}
	return nil
}
