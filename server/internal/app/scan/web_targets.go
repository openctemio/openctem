package scan

// Whole sites a URL exclusion covers are left out of the targets of a tool
// that opens web sites (docs/architecture/web-surface.md, "URL exclusions").

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/scope"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
)

// maxWebNotes bounds the sites and the paths a run's notes name.
const maxWebNotes = 5

// WebTargetSource applies URL exclusions of whole sites (*scope.Service).
type WebTargetSource interface {
	WebTargets(ctx context.Context, tenantID shared.ID, tool string, targets []string) (*scope.WebTargets, error)
}

// FilterWebTargets is targets for a tool that opens web sites ("": the web tools
// of a workflow), without the sites the tenant's URL exclusions keep it from. A
// failed lookup is an error.
func (s *Service) FilterWebTargets(ctx context.Context, tenantID shared.ID, tool string, targets []string) (*scope.WebTargets, error) {
	src, ok := s.scopeExclusions.(WebTargetSource)
	if !ok || len(targets) == 0 {
		return &scope.WebTargets{Targets: targets}, nil
	}
	wt, err := src.WebTargets(ctx, tenantID, tool, targets)
	if err != nil {
		return nil, fmt.Errorf("scope exclusion check failed, nothing dispatched: %w", err)
	}
	return wt, nil
}

// gateWebTargets applies FilterWebTargets to a run's targets and notes what it
// means for the run. A workflow keeps its targets: each step that opens web
// sites leaves them out at its own dispatch.
func (s *Service) gateWebTargets(ctx context.Context, tenantID shared.ID, scanner string, r *resolvedTargets) error {
	if scanner != "" && !stage.SiteTool(scanner) {
		return nil
	}
	wt, err := s.FilterWebTargets(ctx, tenantID, scanner, r.Targets)
	if err != nil {
		return err
	}
	r.ExcludedHints = webHints(wt)
	if i := slices.IndexFunc(wt.LeftOut, func(l scope.WebLeftOut) bool { return l.Rule.OtherSite }); i >= 0 {
		r.ExcludedHints = append(r.ExcludedHints, fmt.Sprintf("%s is left out: %s", wt.LeftOut[i].Target, wt.LeftOut[i].Rule.ResolvedText()))
	}
	if scanner != "" && len(wt.LeftOut) > 0 {
		r.Targets = wt.Targets
		for _, l := range wt.LeftOut {
			if !l.Whole {
				if id, ok := r.Inventory[strings.ToLower(l.Target)]; ok {
					for _, t := range wt.Targets {
						if strings.HasSuffix(t, "://"+strings.ToLower(l.Target)) {
							r.Inventory[strings.ToLower(t)] = id
						}
					}
				}
				continue
			}
			r.Excluded++
			r.ExcludedNames = append(r.ExcludedNames, l.Target)
			if len(r.ExcludedDetail) < MaxListedExcluded {
				r.ExcludedDetail = append(r.ExcludedDetail, ExcludedTarget{Target: l.Target, Rules: []scopedom.RuleRef{l.Rule}})
			}
		}
	}
	if scanner == "" {
		// The run names the exclusion; the targets stay for the other steps.
		for _, l := range wt.LeftOut {
			if l.Rule.OtherSite && len(r.ExcludedDetail) < MaxListedExcluded {
				r.ExcludedDetail = append(r.ExcludedDetail, ExcludedTarget{Target: l.Target, Rules: []scopedom.RuleRef{l.Rule}, WebOnly: true})
			}
		}
	}
	if stage.RedirectSetting(scanner) != "" {
		r.Targets = lastTogether(r.Targets, wt.PathHosts)
	}
	r.Warnings = append(r.Warnings, webNotes(scanner, wt)...)
	return nil
}

// lastTogether is targets with those of last at the end, so that they share as
// few jobs as possible with the others.
func lastTogether(targets, last []string) []string {
	if len(last) == 0 || len(last) == len(targets) {
		return targets
	}
	in := make(map[string]bool, len(last))
	for _, t := range last {
		in[t] = true
	}
	out, end := make([]string, 0, len(targets)), make([]string, 0, len(last))
	for _, t := range targets {
		if in[t] {
			end = append(end, t)
		} else {
			out = append(out, t)
		}
	}
	return append(out, end...)
}

// webNotes says which sites and paths web tools leave alone in a run of scanner
// ("" for a workflow).
func webNotes(scanner string, wt *scope.WebTargets) []string {
	out := make([]string, 0, 4)
	var named, other []scope.WebLeftOut
	for _, l := range wt.LeftOut {
		if l.Rule.OtherSite {
			other = append(other, l)
		} else {
			named = append(named, l)
		}
	}
	if n := len(named); n > 0 {
		names := make([]string, 0, maxWebNotes)
		for _, l := range named[:min(n, maxWebNotes)] {
			names = append(names, fmt.Sprintf("%s (exclusion %s)", l.Site, l.Rule.Pattern))
		}
		out = append(out, fmt.Sprintf("Web tools leave out %d excluded site(s): %s%s", n, strings.Join(names, ", "), moreNote(n)))
	}
	if n := len(other); n > 0 {
		// Without the exclusion: the reader of a note is not known.
		names := make([]string, 0, maxWebNotes)
		for _, l := range other[:min(n, maxWebNotes)] {
			names = append(names, l.Target)
		}
		out = append(out, fmt.Sprintf("Web tools leave out %d target(s) because part of the host is excluded and these tools cannot be kept out of that part: %s%s",
			n, strings.Join(names, ", "), moreNote(n)))
	}
	out = append(out, webHints(wt)...)
	if n := len(wt.PathHosts); n > 0 && (scanner == "" || stage.RedirectSetting(scanner) != "") {
		out = append(out, fmt.Sprintf("The HTTP probe does not follow redirects on %d target(s) because a path of the host is excluded: %s%s. Other targets in the same job are probed the same way; a scan with one job follows none on any target",
			n, strings.Join(wt.PathHosts[:min(n, maxWebNotes)], ", "), moreNote(n)))
	}
	if n := len(wt.PathHosts); n > 0 && (scanner == "" || stage.RedirectSetting(scanner) == "" && !stage.WebTool(scanner)) {
		out = append(out, fmt.Sprintf("Screenshots, and probe tools of your own, cannot be told not to follow redirects: on %d target(s) they may load an excluded path of the host", n))
	}
	if n := len(wt.Shared); n > 0 && (scanner == "" || stage.WebTool(scanner)) {
		names := make([]string, 0, maxWebNotes)
		for _, d := range wt.Shared[:min(n, maxWebNotes)] {
			names = append(names, fmt.Sprintf("%s (exclusion %s)", d.Path, d.Rule.Pattern))
		}
		out = append(out, fmt.Sprintf("Web tools do not request these excluded paths on any host of the same job, also hosts the exclusion does not name: %s%s",
			strings.Join(names, ", "), moreNote(n)))
	}
	return out
}

// webHints has one line per exclusion that leaves out more than it names.
func webHints(wt *scope.WebTargets) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range wt.LeftOut {
		if l.Hint != "" && !seen[l.Rule.Pattern] && len(out) < maxWebNotes {
			seen[l.Rule.Pattern] = true
			out = append(out, fmt.Sprintf("%s is left out of web tools: %s", l.Site, l.Hint))
		}
	}
	return out
}

func moreNote(n int) string {
	if n <= maxWebNotes {
		return ""
	}
	return fmt.Sprintf(" and %d more", n-maxWebNotes)
}
