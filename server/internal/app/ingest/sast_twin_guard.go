package ingest

// Twin snippets in a report that does not cover the whole repository.
// Design: server/docs/architecture/deduplication.md ("Twin snippets in diff
// and partial scans").
//
// A SAST key tells identical snippets of one file apart by their occurrence:
// the ordinal of the snippet among the results of the same report, in line
// order (sastOccurrences). That ordinal is only meaningful when the report
// holds every copy. A pull request scan run against its merge base reports
// only the results its change added, so a new copy of a snippet the
// repository already has gets ordinal 0: the key of the stored copy. If that
// copy was marked a false positive (or accepted, or a duplicate), the new,
// real result would be hidden from the job and left out of the gate, and its
// sighting would land on another place's decision.
//
// The guard gives such a result a key of its own instead: the next ordinal
// after every stored copy. When the new copy is added after the existing ones
// (the usual case) the next full scan of the default branch computes the same
// key, so the finding carries on there with its triage.

import (
	"context"
	"strconv"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// twinProbeBlock is how many ordinals past a report's copies one lookup
// probes for stored copies; maxTwinProbe bounds the probing of one snippet
// group (a file with more stored copies of one snippet than that keeps the
// natural keys past it, as before).
const (
	twinProbeBlock = 16
	maxTwinProbe   = 256
)

// storedFindingStateReader is implemented by the postgres finding
// repository. Optional: without it (tests, mocks) the guard is off and the
// natural keys stand.
type storedFindingStateReader interface {
	// StoredFindingStates returns, for each of the fingerprints the tenant
	// holds a finding under, that finding's state. Tenant scoped.
	StoredFindingStates(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]vulnerability.StoredKeyState, error)
}

// twinGuardCoverage is the coverage the guard trusts: a report that says it
// is a full scan of a branch other than the default one is treated as
// partial, since only a scan of the default branch is ever full (a job of a
// pull request cannot turn the guard off by claiming full coverage).
func twinGuardCoverage(report *ctis.Report) ctis.CoverageType {
	c := report.Metadata.CoverageType
	if c == ctis.CoverageFull && report.Metadata.Branch != nil && !report.Metadata.Branch.IsDefaultBranch {
		return ctis.CoveragePartial
	}
	return c
}

// twinGroup is the results of one report that share a snippet group (asset,
// rule, path, code, logical location).
type twinGroup struct {
	key     vulnerability.IdentityKey // any member's key; the ordinal is replaced
	items   []int
	ordinal []int
}

// at is the group's key forms at ordinal o.
func (g *twinGroup) at(o int) []string {
	return g.key.WithField("occurrence", strconv.Itoa(o)).KeyForms()
}

// stateAt is the stored copy at ordinal o, if any.
func (g *twinGroup) stateAt(o int, from map[string]vulnerability.StoredKeyState) (vulnerability.StoredKeyState, bool) {
	for _, fp := range g.at(o) {
		if s, ok := from[fp]; ok {
			return s, true
		}
	}
	return vulnerability.StoredKeyState{}, false
}

// twinStore is what the guard knows of a group's stored copies: the highest
// stored ordinal (-1: none), how many are live, and whether one of the
// report's own keys names a live copy.
type twinStore struct {
	top     int
	live    int
	liveHit bool
}

// guardSASTTwinsOf re-keys, in a report that is not a full scan, the SAST
// results whose occurrence cannot be trusted. A snippet group is ambiguous
// when
//   - the tenant holds more live copies of it (not fixed, seen on a branch
//     that counts) than the report carries: the report saw only some of
//     them, so its ordinals may name other copies; or
//   - the report is incremental (it lists only what a change added) and one
//     of its keys names a live copy: a result the base already has is never
//     reported by such a scan, so this one is a new copy.
//
// Each result of an ambiguous group takes the ordinal after the highest
// stored copy (of any status) plus its own ordinal in the report, so it can
// never land on a stored copy. A lookup failure keeps the natural keys (as
// before the guard) and is logged.
func guardSASTTwinsOf[T any](ctx context.Context, p *FindingProcessor, tenantID shared.ID, coverage ctis.CoverageType, items []T,
	get func(*T) (shared.ID, *ctis.Finding, *vulnerability.IdentityKey),
	set func(item *T, k vulnerability.IdentityKey, formers []string),
) int {
	if coverage == ctis.CoverageFull || len(items) == 0 {
		return 0
	}
	reader, ok := p.repo.(storedFindingStateReader)
	if !ok {
		return 0
	}
	groups, natural := twinGroupsOf(items, get)
	if len(groups) == 0 {
		return 0
	}
	states, err := reader.StoredFindingStates(ctx, tenantID, natural)
	if err != nil {
		p.logger.Warn("ingest: twin snippet lookup failed, natural keys kept", "error", logger.SanitizeError(err))
		return 0
	}
	guarded := 0
	for _, g := range groups {
		st, err := storedTwins(ctx, reader, tenantID, g, states)
		if err != nil {
			p.logger.Warn("ingest: twin snippet lookup failed, natural keys kept", "error", logger.SanitizeError(err))
			return guarded
		}
		ambiguous := st.live > len(g.items) || (coverage == ctis.CoverageIncremental && st.liveHit)
		if st.top < 0 || !ambiguous {
			continue
		}
		for j, i := range g.items {
			asset, f, _ := get(&items[i])
			k := g.key.WithField("occurrence", strconv.Itoa(st.top+1+g.ordinal[j]))
			set(&items[i], k, withOwnVersion2Key(k, formerKeys(asset, f, k)))
			guarded++
		}
	}
	return guarded
}

// twinGroupsOf groups the SAST results that carry code by snippet group, in
// report order, with every natural key form of the batch.
func twinGroupsOf[T any](items []T, get func(*T) (shared.ID, *ctis.Finding, *vulnerability.IdentityKey)) ([]*twinGroup, []string) {
	byName := map[string]*twinGroup{}
	var (
		groups  []*twinGroup
		natural []string
	)
	for i := range items {
		asset, f, k := get(&items[i])
		if k == nil || k.Kind != vulnerability.IdentityKindSAST || k.Field("snippet") == "" {
			continue
		}
		name, ok := sastSnippetGroup(asset, f)
		if !ok {
			continue
		}
		o, err := strconv.Atoi(k.Field("occurrence"))
		if err != nil {
			continue
		}
		g := byName[name]
		if g == nil {
			g = &twinGroup{key: *k}
			byName[name] = g
			groups = append(groups, g)
		}
		g.items = append(g.items, i)
		g.ordinal = append(g.ordinal, o)
		natural = append(natural, k.KeyForms()...)
	}
	return groups, natural
}

// storedTwins reads what is stored of g: its report's own ordinals from
// states, then, when one of them is stored, the ordinals past them in blocks
// until a block holds none (at most maxTwinProbe).
func storedTwins(ctx context.Context, reader storedFindingStateReader, tenantID shared.ID, g *twinGroup,
	states map[string]vulnerability.StoredKeyState,
) (twinStore, error) {
	st := twinStore{top: -1}
	for _, o := range g.ordinal {
		if s, ok := g.stateAt(o, states); ok {
			st.top = max(st.top, o)
			if s.Live() {
				st.live++
				st.liveHit = true
			}
		}
	}
	if st.top < 0 {
		return st, nil // no stored copy shares a key with this group
	}
	for start := len(g.items); start < maxTwinProbe; start += twinProbeBlock {
		probe := make([]string, 0, 2*twinProbeBlock)
		for o := start; o < start+twinProbeBlock; o++ {
			probe = append(probe, g.at(o)...)
		}
		more, err := reader.StoredFindingStates(ctx, tenantID, probe)
		if err != nil {
			return st, err
		}
		found := false
		for o := start; o < start+twinProbeBlock; o++ {
			if s, ok := g.stateAt(o, more); ok {
				found = true
				st.top = max(st.top, o)
				if s.Live() {
					st.live++
				}
			}
		}
		if !found {
			break
		}
	}
	return st, nil
}
