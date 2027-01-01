package scan

// The targets of a run as its record keeps them: what was sent and what was
// left out, with the reason (docs/specs/why-a-scan-was-allowed.md).

import (
	"math"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
)

// Reasons of refusals that are not a skip reason.
const (
	leftOutRefused     = "refused"
	leftOutZoneRefused = "zone_refused"
)

// runTargets is what a run over targets records: the targets, and what
// resolution, scan creation and zone routing left out (sc and resolved nil:
// nothing of them; plan nil: no zone routing).
func runTargets(sc *scan.Scan, targets []string, resolved *resolvedTargets, plan *zonePlan) scopedom.RunTargets {
	out := scopedom.RunTargets{Targets: targets}
	var notResolving []string
	if resolved != nil {
		notResolving = resolved.NotResolving
	}
	for _, g := range skipGroups(math.MaxInt, nil, resolved, notResolving, plan) {
		decision := scopedom.DecisionRefused
		switch g.Reason {
		case SkipExcluded:
			out.LeftOut = append(out.LeftOut, excludedLeftOut(resolved, g)...)
			continue
		case SkipNotConfirmed, SkipWildcardOnly, SkipProviderAddress:
			decision = scopedom.DecisionUndecided
		}
		out.LeftOut = append(out.LeftOut, scopedom.LeftOut{Decision: decision, Reason: g.Reason, Count: g.Count, Names: g.Targets})
	}
	if sc != nil {
		byCode := map[string][]string{}
		var codes []string
		for _, t := range sc.SkippedTargets {
			if _, ok := byCode[t.Code]; !ok {
				codes = append(codes, t.Code)
			}
			byCode[t.Code] = append(byCode[t.Code], t.Target)
		}
		for _, code := range codes {
			out.LeftOut = append(out.LeftOut, scopedom.LeftOut{Decision: scopedom.DecisionRefused, Reason: code,
				Count: len(byCode[code]), Names: byCode[code]})
		}
	}
	if plan != nil {
		for _, u := range plan.Uncovered {
			out.NotDispatched = append(out.NotDispatched, u.Target)
		}
	}
	return out
}

// excludedLeftOut splits the excluded targets by the exclusion that left
// them out, where the run knows it and the exclusion may be named.
func excludedLeftOut(resolved *resolvedTargets, g SkipGroup) []scopedom.LeftOut {
	var out []scopedom.LeftOut
	at := map[string]int{}
	attributed := map[string]bool{}
	left := g.Count
	for _, e := range resolved.ExcludedDetail {
		if e.Cut || e.WebOnly || left == 0 {
			continue
		}
		i := slices.IndexFunc(e.Rules, func(r scopedom.RuleRef) bool {
			return r.ID != "" && !r.HidesNames() && r.ResolvedName == ""
		})
		if i < 0 {
			continue
		}
		rule := e.Rules[i]
		n, ok := at[rule.ID]
		if !ok {
			n = len(out)
			at[rule.ID] = n
			out = append(out, scopedom.LeftOut{Decision: scopedom.DecisionExcluded, Reason: SkipExcluded,
				RuleID: rule.ID, Pattern: rule.Pattern})
		}
		out[n].Count++
		out[n].Names = append(out[n].Names, e.Target)
		attributed[e.Target] = true
		left--
	}
	if left > 0 {
		rest := scopedom.LeftOut{Decision: scopedom.DecisionExcluded, Reason: SkipExcluded, Count: left}
		for _, t := range g.Targets {
			if !attributed[t] {
				rest.Names = append(rest.Names, t)
			}
		}
		out = append(out, rest)
	}
	return out
}

// connectorRunTargets adds what the connector dispatch gate left out.
func connectorRunTargets(sc *scan.Scan, resolved *resolvedTargets, gated *DispatchTargets) scopedom.RunTargets {
	out := runTargets(sc, gated.Allowed, resolved, nil)
	if n := len(gated.Excluded); n > 0 {
		out.LeftOut = append(out.LeftOut, scopedom.LeftOut{Decision: scopedom.DecisionExcluded, Reason: SkipExcluded,
			Count: n, Names: gated.Excluded})
	}
	byCode := map[string]int{}
	for _, r := range gated.Refused {
		code := r.Code
		if code == "" {
			code = leftOutRefused
		}
		i, ok := byCode[code]
		if !ok {
			i = len(out.LeftOut)
			byCode[code] = i
			out.LeftOut = append(out.LeftOut, scopedom.LeftOut{Decision: scopedom.DecisionRefused, Reason: code})
		}
		out.LeftOut[i].Count++
		out.LeftOut[i].Names = append(out.LeftOut[i].Names, r.Target)
	}
	return out
}
