package scope

// Patterns of one CI trust that another of its patterns covers
// (docs/rfcs/RFC-054-scope-model.md, "Repository entries and CI trusts").
//
// A trust may name a namespace and a repository under it
// ("host/team/*" and "host/team/sub/app"). The namespace's entry already
// puts the repository in scope, so the narrower pattern gets no entry of
// its own (outcome covered, with the covering pattern). Rules:
//
//   - Scope is never lost: a narrower entry the trust created earlier is
//     retired only when the covering entry existed before this sync and is
//     in effect; until then it is kept, and a later sync retires it.
//   - An entry a person created is never touched: a covered pattern with an
//     equal entry a person made is linked and kept, as before.
//   - A link that records a person's deletion stays, so the entry is not
//     created again if the wider pattern goes later.
//   - When the wider pattern leaves the trust, the narrower one is no longer
//     covered and the same sync creates (or links) its entry before the
//     wider entry retires.
//
// SyncCITrust and PlanCITrust share the walk and the decision below so the
// dry run answers what the sync does.

import (
	"context"
	"errors"
	"sort"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ciTrustWant is a trust's wanted patterns: normalized and deduplicated in
// the trust's order, each pattern's wider patterns of the trust (widest
// first), and a walk order in which every pattern comes after the patterns
// that cover it.
type ciTrustWant struct {
	patterns []string
	wanted   map[string]bool
	coverers map[string][]string
	order    []string
}

func ciTrustWanted(patterns []string) ciTrustWant {
	w := ciTrustWant{wanted: map[string]bool{}, coverers: map[string][]string{}}
	for _, p := range patterns {
		if p = scopedom.NormalizeRepositoryPattern(p); p != "" && !w.wanted[p] {
			w.wanted[p] = true
			w.patterns = append(w.patterns, p)
		}
	}
	for _, p := range w.patterns {
		w.coverers[p] = scopedom.RepositoryCoverers(p, w.patterns)
	}
	// A pattern's coverers are a strict subset of the coverers of anything
	// it covers, so fewer coverers comes first.
	w.order = append([]string(nil), w.patterns...)
	sort.SliceStable(w.order, func(i, j int) bool { return len(w.coverers[w.order[i]]) < len(w.coverers[w.order[j]]) })
	return w
}

// split sorts the trust's links into those of wanted patterns (by pattern)
// and those of patterns it no longer claims.
func (w ciTrustWant) split(links []scopedom.CITrustLink) (map[string]scopedom.CITrustLink, []scopedom.CITrustLink) {
	have := map[string]scopedom.CITrustLink{}
	var drop []scopedom.CITrustLink
	for _, l := range links {
		if w.wanted[l.Pattern] {
			have[l.Pattern] = l
		} else {
			drop = append(drop, l)
		}
	}
	return have, drop
}

// covering is the widest pattern of the trust that covers p and holds an
// entry after its own step.
func (w ciTrustWant) covering(held map[string]ciTrustHold, p string) (string, ciTrustHold, bool) {
	for _, c := range w.coverers[p] {
		if h := held[c]; h.has {
			return c, h, true
		}
	}
	return "", ciTrustHold{}, false
}

// outcomes lists the per-pattern outcomes in the trust's order.
func (w ciTrustWant) outcomes(res map[string]scopedom.CITrustSyncOutcome) []scopedom.CITrustSyncOutcome {
	out := make([]scopedom.CITrustSyncOutcome, 0, len(res))
	for _, p := range w.patterns {
		if o, ok := res[p]; ok {
			out = append(out, o)
		}
	}
	return out
}

// ciTrustHold is what a pattern holds in scope after its step: an entry
// (target; nil for one a dry run would create) and whether that entry is
// new in this sync (fresh: it cannot stand in for a narrower entry yet).
type ciTrustHold struct {
	has    bool
	fresh  bool
	target *shared.ID
}

// outcomeHold is what a pattern that is not covered holds after its step.
func outcomeHold(o scopedom.CITrustSyncOutcome) ciTrustHold {
	switch o.Action {
	case scopedom.CITrustKept, scopedom.CITrustLinked:
		return ciTrustHold{has: o.TargetID != nil, target: o.TargetID}
	case scopedom.CITrustCreated:
		return ciTrustHold{has: true, fresh: true, target: o.TargetID}
	}
	return ciTrustHold{}
}

// coveredHold is what a covered pattern holds: its own entry when it kept
// or linked one, otherwise the covering entry.
func coveredHold(o scopedom.CITrustSyncOutcome, cover ciTrustHold) ciTrustHold {
	if o.Action == scopedom.CITrustCovered {
		return cover
	}
	return outcomeHold(o)
}

// coveredStep is what happens to a covered pattern.
type coveredStep int

const (
	// coveredNone: no entry of its own; nothing to write.
	coveredNone coveredStep = iota
	// coveredLink: an equal entry exists (a person's, or another trust's);
	// it is linked as before.
	coveredLink
	// coveredKeep: the link and its entry stay (a person's entry, or the
	// covering entry is not in effect yet).
	coveredKeep
	// coveredRetire: the trust's own entry for it is unlinked and retired.
	coveredRetire
)

// coveredCITrustStep decides a covered pattern's step from the store (reads
// only). existing is the equal entry to link (coveredLink).
func (s *Service) coveredCITrustStep(ctx context.Context, tenantID shared.ID, p string, l scopedom.CITrustLink, linked bool,
	cover ciTrustHold) (coveredStep, *shared.ID, error) {
	if !linked {
		ex, err := s.targetRepo.FindByPattern(ctx, tenantID, scopedom.TargetTypeRepository, p)
		if err != nil || ex == nil {
			return coveredNone, nil, err
		}
		id := ex.ID
		return coveredLink, &id, nil
	}
	if l.TargetID == nil {
		return coveredNone, nil, nil // the link records a person's deletion: it stays
	}
	t, err := s.targetRepo.GetByID(ctx, tenantID, *l.TargetID)
	switch {
	case errors.Is(err, shared.ErrNotFound) || errors.Is(err, scopedom.ErrTargetNotFound):
		return coveredRetire, nil, nil // the entry is gone: only the link goes
	case err != nil:
		return 0, nil, err
	}
	if t.Origin() != scopedom.OriginCITrust {
		return coveredKeep, nil, nil // a person's entry stays theirs
	}
	inEffect, err := s.ciTrustEntryInEffect(ctx, tenantID, cover)
	if err != nil {
		return 0, nil, err
	}
	if !inEffect {
		return coveredKeep, nil, nil
	}
	return coveredRetire, nil, nil
}

// ciTrustEntryInEffect reports whether the covering entry existed before
// this sync and is in effect now.
func (s *Service) ciTrustEntryInEffect(ctx context.Context, tenantID shared.ID, h ciTrustHold) (bool, error) {
	if !h.has || h.fresh || h.target == nil {
		return false, nil
	}
	t, err := s.targetRepo.GetByID(ctx, tenantID, *h.target)
	if errors.Is(err, shared.ErrNotFound) || errors.Is(err, scopedom.ErrTargetNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return t.Status() == scopedom.StatusActive, nil
}

// coveredOutcome is the outcome a covered pattern's step reports.
func coveredOutcome(p string, step coveredStep, l scopedom.CITrustLink, existing *shared.ID, cover string, h ciTrustHold) scopedom.CITrustSyncOutcome {
	switch step {
	case coveredLink:
		return scopedom.CITrustSyncOutcome{Pattern: p, Action: scopedom.CITrustLinked, TargetID: existing}
	case coveredKeep:
		return scopedom.CITrustSyncOutcome{Pattern: p, Action: scopedom.CITrustKept, TargetID: l.TargetID}
	}
	return scopedom.CITrustSyncOutcome{Pattern: p, Action: scopedom.CITrustCovered, CoveredBy: cover, TargetID: h.target}
}

// syncCoveredCITrust carries out a covered pattern's step. The covering
// entry is already in place (the walk handles wider patterns first), so a
// retired entry never leaves the repository out of scope.
func (s *Service) syncCoveredCITrust(ctx context.Context, tenantID, trustID shared.ID, p string, l scopedom.CITrustLink, linked bool,
	cover string, h ciTrustHold) (scopedom.CITrustSyncOutcome, error) {
	step, existing, err := s.coveredCITrustStep(ctx, tenantID, p, l, linked, h)
	if err != nil {
		return scopedom.CITrustSyncOutcome{Pattern: p}, err
	}
	switch step {
	case coveredLink:
		if err := s.ciTrustLinks.Put(ctx, tenantID, trustID, p, *existing); err != nil {
			return scopedom.CITrustSyncOutcome{Pattern: p}, err
		}
	case coveredRetire:
		if err := s.ciTrustLinks.Delete(ctx, tenantID, trustID, p); err != nil {
			return scopedom.CITrustSyncOutcome{Pattern: p}, err
		}
		if err := s.retireCITrustEntry(ctx, tenantID, l.TargetID); err != nil {
			return scopedom.CITrustSyncOutcome{Pattern: p}, err
		}
	}
	return coveredOutcome(p, step, l, existing, cover, h), nil
}

// linksCover reports whether the trust's links already answer every
// pattern: a pattern needs its own link unless a wider pattern of the
// trust holds an entry, and a covered pattern that still links an entry
// may have a redundant entry to retire (a sync decides).
func linksCover(links []scopedom.CITrustLink, patterns []string) bool {
	w := ciTrustWanted(patterns)
	have, _ := w.split(links)
	for _, p := range w.patterns {
		l, ok := have[p]
		covered := false
		for _, c := range w.coverers[p] {
			if cl, ok := have[c]; ok && cl.TargetID != nil {
				covered = true
				break
			}
		}
		switch {
		case covered && ok && l.TargetID != nil:
			return false
		case covered:
			continue
		case !ok:
			return false
		}
	}
	return true
}
