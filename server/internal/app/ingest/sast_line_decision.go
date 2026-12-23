package ingest

// Decisions and what they were made on (docs/architecture/deduplication.md,
// "What a decision was made on").
//
// A finding whose reports carried no code is keyed on its line. When a later
// report carries the code the finding is re-keyed on it, and the line stays a
// former key. A line says little about which problem stands there, so a
// decision made by a person never moves to code it was not made on, and never
// comes back from the code to the line: the result becomes a finding of its
// own, open, with a timeline entry that names the decided one.
//
// A secret is the same: two secrets can have one mask, so a decision made on a
// mask never moves to a keyed hash of the value, and one made on a hash is not
// taken over by a mask. So is a web finding: the names of all parameters of an
// address do not say which of them was judged.

import (
	"context"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// decidedKeyReader reads the stored findings a former key leads to (the
// postgres finding repository). Optional, like fingerprintAliasResolver.
type decidedKeyReader interface {
	fingerprintAliasResolver
	// StoredEvidence returns, by current key, what the findings a rule applies
	// to were found on: decided code and secret findings, every web finding,
	// and decided findings without an identity tuple.
	StoredEvidence(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]vulnerability.StoredEvidence, error)
}

// separateFindingLinker writes the timeline entries of a separate finding.
type separateFindingLinker interface {
	LinkSeparateFindings(ctx context.Context, tenantID shared.ID, pairs []vulnerability.SeparateFinding) error
}

// lineCandidate is one result as the line rule sees it.
type lineCandidate struct {
	identity *vulnerability.IdentityKey
}

// evidenceFields is, by kind, the field of the key that says exactly what was
// found.
var evidenceFields = map[string]string{
	vulnerability.IdentityKindSAST:   "snippet",
	vulnerability.IdentityKindSecret: "secret",
	vulnerability.IdentityKindDAST:   vulnerability.IdentityFieldWeakParameter,
}

// ruled reports whether the rule applies to the result: code, secrets and web
// findings.
func (c lineCandidate) ruled() bool {
	return c.identity != nil && evidenceFields[c.identity.Kind] != ""
}

func (c lineCandidate) web() bool { return c.identity.Kind == vulnerability.IdentityKindDAST }

// evidence is the hash of the code, the keyed hash of the secret or the weak
// parameter the result is keyed on. "" for one keyed on its line, its mask or
// its address.
func (c lineCandidate) evidence() string { return c.identity.Field(evidenceFields[c.identity.Kind]) }

// addressKey is the key of a web result without its weak parameter.
func (c lineCandidate) addressKey() string {
	return c.identity.WithoutField(vulnerability.IdentityFieldWeakParameter).Fingerprint()
}

// lineRule decides, for one batch, which results must become (or stay)
// findings of their own although one of their former keys leads to a stored
// finding, a decided one unless said otherwise:
//   - a result without code whose line is a former key of a decided finding
//     that is keyed on its code: the code may have moved, and something else
//     may stand on the line now (the same for a mask, and a decided finding
//     keyed on the hash of the secret);
//   - a result with code on the line of a decided finding stored without code:
//     nobody can tell whether the decision was made on this code (the same for
//     the hash of a secret and a finding decided on its mask);
//   - a result with other code than the decided finding: the oldest keys name
//     the line and not the code, so one can lead to it;
//   - a web result that names its weak parameter, and a finding decided
//     without it in its key, unless the address has one parameter only and the
//     same one is stored (mayTakeWeb); the other way round, a web result that
//     names none and a finding decided on one; and
//   - a web result for one parameter and an open finding known to be about
//     another one, which waits for its own.
//
// It reads the database only for results one of whose former keys a stored
// finding holds: an upload without such results costs nothing.
type lineRule struct {
	reader   decidedKeyReader
	tenantID shared.ID
	items    []lineCandidate
	// apart is, by item index, the current key of the stored finding the result
	// is kept apart from and may be the same as.
	apart map[int]string
	// perAddress counts the web results of the batch by addressKey.
	perAddress map[string]int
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

// newLineRule returns nil when the batch has no code, secret or web result or
// the repository cannot read decisions (tests, mocks); a nil rule refuses
// nothing.
func newLineRule(p *FindingProcessor, tenantID shared.ID, items []lineCandidate) *lineRule {
	reader, ok := p.repo.(decidedKeyReader)
	if !ok || !slices.ContainsFunc(items, lineCandidate.ruled) {
		return nil
	}
	return &lineRule{reader: reader, tenantID: tenantID, items: items, apart: map[int]string{}}
}

// failed is the lookup error of the batch, if any.
func (r *lineRule) failed() error {
	if r == nil {
		return nil
	}
	return r.err
}

// mayTakeWeb reports whether a web result may take over the stored finding d.
func (r *lineRule) mayTakeWeb(it lineCandidate, d vulnerability.StoredEvidence) bool {
	weak := it.evidence()
	if !d.Decided {
		known := d.On
		if known == "" {
			known = d.Shown
		}
		return weak == "" || known == "" || weak == known
	}
	if weak == d.On {
		return true
	}
	// Decided under the address. With one parameter name, and the same place
	// and name stored, there was nothing else to judge.
	return d.On == "" && d.OneName && weak == d.Shown && r.onlyResultOfAddress(it)
}

// onlyResultOfAddress reports whether the batch has no other result that had
// the same key before the weak parameter was part of it.
func (r *lineRule) onlyResultOfAddress(it lineCandidate) bool {
	if r.perAddress == nil {
		r.perAddress = map[string]int{}
		for _, other := range r.items {
			if other.identity != nil && other.web() {
				r.perAddress[other.addressKey()]++
			}
		}
	}
	return r.perAddress[it.addressKey()] == 1
}

// mayTake reports whether the result may take over the stored finding d.
func (r *lineRule) mayTake(it lineCandidate, d vulnerability.StoredEvidence) bool {
	if it.web() {
		return r.mayTakeWeb(it, d)
	}
	return !d.Decided || !d.Keyed || it.evidence() == d.On
}

// refuse returns those of held whose item must not take the finding over.
func (r *lineRule) refuse(ctx context.Context, held []heldKey) map[heldKey]bool {
	if r == nil || r.err != nil {
		return nil
	}
	held = slices.DeleteFunc(held, func(h heldKey) bool { return !r.items[h.item].ruled() })
	if len(held) == 0 {
		return nil
	}
	keys := make([]string, 0, len(held))
	for _, h := range held {
		keys = append(keys, h.current)
	}
	slices.Sort(keys)
	stored, err := r.reader.StoredEvidence(ctx, r.tenantID, slices.Compact(keys))
	if err != nil {
		r.err = err
		return nil
	}
	out := map[heldKey]bool{}
	for _, h := range held {
		d, ok := stored[h.current]
		it := r.items[h.item]
		if !ok || r.mayTake(it, d) {
			continue
		}
		out[h] = true
		if it.web() && d.On != "" && it.evidence() != "" {
			continue // two parameters, both known: nothing to compare by hand
		}
		r.apart[h.item] = h.current
	}
	return out
}

// dropAliases removes from aliases (former key to current key) those a result
// without code, with a mask only or without its weak parameter must not
// follow. keyOf is the key of an item.
func (r *lineRule) dropAliases(ctx context.Context, aliases map[string]string, keyOf func(item int) string) {
	if r == nil || len(aliases) == 0 {
		return
	}
	var held []heldKey
	for i, it := range r.items {
		if current, ok := aliases[keyOf(i)]; ok && it.ruled() && it.evidence() == "" {
			held = append(held, heldKey{item: i, current: current})
		}
	}
	for h := range r.refuse(ctx, held) {
		delete(aliases, keyOf(h.item))
	}
}

// apartByKey is apart by the key the separate finding is stored under.
func (r *lineRule) apartByKey(keyOf func(item int) string) map[string]string {
	if r == nil {
		return nil
	}
	out := make(map[string]string, len(r.apart))
	for i, fp := range r.apart {
		out[keyOf(i)] = fp
	}
	return out
}

// linkSeparateFindings records on both timelines that a created finding was
// kept apart from a stored one. Best effort: the finding is already open.
func (p *FindingProcessor) linkSeparateFindings(ctx context.Context, tenantID shared.ID, created []*vulnerability.Finding, apartFrom map[string]string) {
	linker, ok := p.repo.(separateFindingLinker)
	if !ok || len(apartFrom) == 0 {
		return
	}
	var pairs []vulnerability.SeparateFinding
	for _, f := range created {
		if fp := apartFrom[f.Fingerprint()]; fp != "" {
			pairs = append(pairs, vulnerability.SeparateFinding{FindingID: f.ID(), StoredFingerprint: fp})
		}
	}
	if err := linker.LinkSeparateFindings(ctx, tenantID, pairs); err != nil {
		p.logger.Warn("failed to link a new finding to the stored one", "error", err, "count", len(pairs))
	}
}

// withoutDecidedLineKeys removes, from former keys resolved to their finding's
// current key, those of a decided finding keyed on its code, on the hash of a
// secret or on its weak parameter. Ingest does not let a result without it
// reach that finding, so its former keys must not be reported as known: the
// sender would leave the result out.
func (p *FindingProcessor) withoutDecidedLineKeys(ctx context.Context, tenantID shared.ID, aliases map[string]string) error {
	reader, ok := p.repo.(decidedKeyReader)
	if !ok || len(aliases) == 0 {
		return nil
	}
	current := make([]string, 0, len(aliases))
	for _, fp := range aliases {
		current = append(current, fp)
	}
	stored, err := reader.StoredEvidence(ctx, tenantID, current)
	if err != nil {
		return fmt.Errorf("check stored findings: %w", err)
	}
	for alias, fp := range aliases {
		if d := stored[fp]; d.Decided && d.On != "" {
			delete(aliases, alias)
		}
	}
	return nil
}
