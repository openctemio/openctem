package scope

// Why a run's targets were or were not scanned: groups of targets by decision
// and rule, decided when the run is created. Counts are always the true
// numbers; the names are bounded, and a group whose list was cut says so.

import (
	"cmp"
	"slices"
	"time"
)

// Decisions on a target.
const (
	DecisionInScopeEntry  = "in_scope_entry"
	DecisionInScopeLetter = "in_scope_letter"
	// DecisionNoEntry: sent, and no scope entry covers it (an internal
	// address admitted by its scan zone, for instance).
	DecisionNoEntry   = "no_entry"
	DecisionUndecided = "undecided"
	DecisionExcluded  = "excluded"
	DecisionRefused   = "refused"
)

// Bounds of one record.
const (
	MaxDecisionNames          = 2000
	MaxDecisionExceptionNames = 200
	MaxDecisionGroups         = 500
	MaxDecisionNameBytes      = 512
)

// DecisionReasonOtherRules is the reason of the group that holds the targets
// of the rules beyond MaxDecisionGroups.
const DecisionReasonOtherRules = "other_rules"

// RunTargets is what a run was created with.
type RunTargets struct {
	// Targets are the run's targets after the dispatch checks.
	Targets []string
	// NotDispatched are the ones among Targets that no job takes (no scan
	// zone covers them); each is in LeftOut too.
	NotDispatched []string
	// LeftOut are the targets the run does not scan.
	LeftOut []LeftOut
}

// LeftOut is a group of targets a run does not scan.
type LeftOut struct {
	Decision string
	Reason   string
	// Count is the full number; Names may be fewer.
	Count int
	Names []string
	// RuleID names the exclusion, when one is known, and Pattern is its
	// pattern.
	RuleID  string
	Pattern string
}

// DecisionRule is a scope entry or exclusion a group names.
type DecisionRule struct {
	ID           string     `json:"id"`
	TargetType   string     `json:"target_type,omitempty"`
	Pattern      string     `json:"pattern,omitempty"`
	MaxTier      string     `json:"max_tier,omitempty"`
	Source       string     `json:"authorization_source,omitempty"`
	ProgramID    string     `json:"program_id,omitempty"`
	LetterID     string     `json:"letter_id,omitempty"`
	LetterSHA256 string     `json:"letter_sha256,omitempty"`
	ApprovedBy   []string   `json:"approved_by,omitempty"`
	ApprovedAt   *time.Time `json:"approved_at,omitempty"`
}

// DecisionGroup is the targets with one decision, reason and rule.
type DecisionGroup struct {
	Decision string   `json:"decision"`
	Reason   string   `json:"reason,omitempty"`
	RuleID   string   `json:"rule_id,omitempty"`
	Count    int      `json:"count"`
	Names    []string `json:"names"`
	Cut      bool     `json:"cut,omitempty"`
}

// RunDecisions is the record of one run.
type RunDecisions struct {
	Version int `json:"version"`
	// Targets counts every target of the run, scanned or left out.
	Targets int `json:"targets"`
	// Unchecked counts sent targets beyond the evaluation limit: no decision
	// is recorded for them.
	Unchecked int             `json:"unchecked,omitempty"`
	Groups    []DecisionGroup `json:"groups"`
	Rules     []DecisionRule  `json:"rules"`
	Cut       bool            `json:"cut,omitempty"`
}

// RunDecisionsVersion is the format version of a record.
const RunDecisionsVersion = 1

var decisionOrder = map[string]int{
	DecisionRefused: 0, DecisionExcluded: 1, DecisionUndecided: 2,
	DecisionNoEntry: 3, DecisionInScopeLetter: 4, DecisionInScopeEntry: 5,
}

// DecisionBuilder collects the decisions of a run.
type DecisionBuilder struct {
	groups    map[[3]string]*DecisionGroup
	rules     map[string]DecisionRule
	unchecked int
}

// NewDecisionBuilder returns an empty builder.
func NewDecisionBuilder() *DecisionBuilder {
	return &DecisionBuilder{groups: map[[3]string]*DecisionGroup{}, rules: map[string]DecisionRule{}}
}

// Add records count targets with one decision; names may be fewer than count.
func (b *DecisionBuilder) Add(decision, reason, ruleID string, count int, names ...string) {
	if count <= 0 {
		return
	}
	k := [3]string{decision, reason, ruleID}
	g, ok := b.groups[k]
	if !ok {
		g = &DecisionGroup{Decision: decision, Reason: reason, RuleID: ruleID, Names: []string{}}
		b.groups[k] = g
	}
	g.Count += count
	for _, n := range names {
		if len(g.Names) >= MaxDecisionNames {
			break
		}
		if n != "" && len(n) <= MaxDecisionNameBytes {
			g.Names = append(g.Names, n)
		}
	}
}

// Rule describes a rule groups name.
func (b *DecisionBuilder) Rule(r DecisionRule) { b.rules[r.ID] = r }

// HasRule reports whether the rule is described already.
func (b *DecisionBuilder) HasRule(id string) bool { _, ok := b.rules[id]; return ok }

// Unchecked counts targets no decision was made for.
func (b *DecisionBuilder) Unchecked(n int) {
	if n > 0 {
		b.unchecked += n
	}
}

// Build bounds the record.
func (b *DecisionBuilder) Build() *RunDecisions {
	out := &RunDecisions{Version: RunDecisionsVersion, Unchecked: b.unchecked, Targets: b.unchecked,
		Groups: []DecisionGroup{}, Rules: []DecisionRule{}, Cut: b.unchecked > 0}
	all := make([]DecisionGroup, 0, len(b.groups))
	for _, g := range b.groups {
		out.Targets += g.Count
		all = append(all, *g)
	}
	byDecision := func(x, y DecisionGroup) int {
		return cmp.Or(cmp.Compare(decisionOrder[x.Decision], decisionOrder[y.Decision]),
			cmp.Compare(y.Count, x.Count), cmp.Compare(x.Reason, y.Reason), cmp.Compare(x.RuleID, y.RuleID))
	}
	slices.SortFunc(all, byDecision)
	all = foldGroups(all, byDecision)
	shareNames(all)
	used := map[string]bool{}
	for _, g := range all {
		g.Cut = len(g.Names) < g.Count
		out.Cut = out.Cut || g.Cut
		out.Groups = append(out.Groups, g)
		if r, ok := b.rules[g.RuleID]; ok && !used[g.RuleID] {
			used[g.RuleID] = true
			out.Rules = append(out.Rules, r)
		}
	}
	slices.SortFunc(out.Rules, func(x, y DecisionRule) int { return cmp.Compare(x.ID, y.ID) })
	return out
}

// foldGroups keeps at most MaxDecisionGroups groups: the smallest are folded
// into one group per decision, which keeps their counts and names no rule.
func foldGroups(all []DecisionGroup, order func(x, y DecisionGroup) int) []DecisionGroup {
	if len(all) <= MaxDecisionGroups {
		return all
	}
	bySize := slices.Clone(all)
	slices.SortStableFunc(bySize, func(x, y DecisionGroup) int { return cmp.Compare(y.Count, x.Count) })
	keep := MaxDecisionGroups - len(decisionOrder)
	out := slices.Clone(bySize[:keep])
	folded := map[string]*DecisionGroup{}
	for _, g := range bySize[keep:] {
		f, ok := folded[g.Decision]
		if !ok {
			f = &DecisionGroup{Decision: g.Decision, Reason: DecisionReasonOtherRules, Names: []string{}}
			folded[g.Decision] = f
		}
		f.Count += g.Count
		if room := MaxDecisionExceptionNames - len(f.Names); room > 0 {
			f.Names = append(f.Names, g.Names[:min(room, len(g.Names))]...)
		}
	}
	for _, f := range folded {
		out = append(out, *f)
	}
	slices.SortFunc(out, order)
	return out
}

// shareNames bounds the names: exception groups first, then the in-scope
// groups share the rest, smallest first so that they are named in full.
func shareNames(groups []DecisionGroup) {
	budget := MaxDecisionNames
	var covered []int
	for i := range groups {
		g := &groups[i]
		if g.Decision == DecisionInScopeEntry || g.Decision == DecisionInScopeLetter {
			covered = append(covered, i)
			continue
		}
		n := min(len(g.Names), MaxDecisionExceptionNames, budget)
		g.Names = g.Names[:n]
		budget -= n
	}
	slices.SortStableFunc(covered, func(x, y int) int { return cmp.Compare(len(groups[x].Names), len(groups[y].Names)) })
	for i, at := range covered {
		g := &groups[at]
		n := min(len(g.Names), budget/(len(covered)-i))
		g.Names = g.Names[:n]
		budget -= n
	}
}
