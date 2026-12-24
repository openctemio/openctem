package scan

// Whole sites a URL exclusion covers are left out of the targets of a tool
// that opens web sites (docs/architecture/web-surface.md, "URL exclusions").

import (
	"context"
	"fmt"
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
	WebTargets(ctx context.Context, tenantID shared.ID, targets []string) (*scope.WebTargets, error)
}

// FilterWebTargets is targets for a tool that opens web sites, without the
// sites the tenant's URL exclusions cover. A failed lookup is an error.
func (s *Service) FilterWebTargets(ctx context.Context, tenantID shared.ID, targets []string) (*scope.WebTargets, error) {
	src, ok := s.scopeExclusions.(WebTargetSource)
	if !ok || len(targets) == 0 {
		return &scope.WebTargets{Targets: targets}, nil
	}
	wt, err := src.WebTargets(ctx, tenantID, targets)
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
	wt, err := s.FilterWebTargets(ctx, tenantID, r.Targets)
	if err != nil {
		return err
	}
	r.ExcludedHints = webHints(wt)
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
	r.Warnings = append(r.Warnings, webNotes(wt)...)
	return nil
}

// webNotes says which sites and paths web tools leave alone in a run.
func webNotes(wt *scope.WebTargets) []string {
	out := make([]string, 0, 2)
	if n := len(wt.LeftOut); n > 0 {
		names := make([]string, 0, maxWebNotes)
		for _, l := range wt.LeftOut[:min(n, maxWebNotes)] {
			names = append(names, fmt.Sprintf("%s (exclusion %s)", l.Site, l.Rule.Pattern))
		}
		out = append(out, fmt.Sprintf("Web tools leave out %d excluded site(s): %s%s", n, strings.Join(names, ", "), moreNote(n)))
	}
	out = append(out, webHints(wt)...)
	if n := len(wt.Shared); n > 0 {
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
