package scanrun

// A step whose tool opens web sites is not given the sites a URL exclusion
// covers, whether they are the run's own targets or came from an earlier step.

import (
	"context"
	"fmt"
	"slices"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// WebTargetFilter leaves excluded sites out of a target list (*scan.Service).
type WebTargetFilter interface {
	FilterWebTargets(ctx context.Context, tenantID shared.ID, tool string, targets []string) (*scope.WebTargets, error)
}

func opensSites(resolved scanapp.StepTool) bool {
	return resolved.HasStage && stage.OpensSites(resolved.Stage.Key) || stage.SiteTool(resolved.Name)
}

// dropExcludedSites is the step's targets without the excluded sites. A step
// left with none has no inputs.
func (s *Service) dropExcludedSites(ctx context.Context, run *scanrun.Run, stepKey string, resolved scanapp.StepTool, st *scanapp.StepTargets) (*scanapp.StepTargets, error) {
	f, ok := s.targetGate.(WebTargetFilter)
	if !ok || !opensSites(resolved) {
		return st, nil
	}
	wt, err := f.FilterWebTargets(ctx, run.TenantID, resolved.Name, chunkTargets(st, run.Context))
	if err != nil {
		return nil, fmt.Errorf("step %s: %w", stepKey, err)
	}
	var noRedirect []string
	if stage.RedirectSetting(resolved.Name) != "" {
		noRedirect = wt.PathHosts
	}
	if len(wt.PathHosts) > 0 && stage.RedirectSetting(resolved.Name) == "" && !stage.WebTool(resolved.Name) {
		s.logger.Warn("a tool without a setting for redirects opens hosts of which a path is excluded", "run_id", run.ID.String(),
			"step_key", logger.SanitizeValue(stepKey), "tool", logger.SanitizeValue(resolved.Name), "hosts", len(wt.PathHosts))
	}
	if len(wt.LeftOut) == 0 {
		if len(noRedirect) == 0 {
			return st, nil
		}
		out := &scanapp.StepTargets{Targets: wt.Targets, NoRedirect: noRedirect}
		if st != nil {
			out.Refused, out.Reason = st.Refused, st.Reason
		}
		return out, nil
	}
	// An exclusion that leaves out more than it names comes first.
	first := wt.LeftOut[max(0, slices.IndexFunc(wt.LeftOut, func(l scope.WebLeftOut) bool { return l.Hint != "" }))]
	reason := fmt.Sprintf("%d excluded site(s) left out, for example %s by the exclusion %q", len(wt.LeftOut), first.Site, first.Rule.Pattern)
	if first.Rule.OtherSite {
		reason = fmt.Sprintf("%d site(s) left out, for example %s: %s", len(wt.LeftOut), first.Site, first.Rule.ResolvedText())
	}
	if first.Hint != "" {
		reason = fmt.Sprintf("%d excluded site(s) left out, for example %s: %s", len(wt.LeftOut), first.Site, first.Hint)
	}
	s.logger.Info("excluded sites were left out of a step", "run_id", run.ID.String(),
		"step_key", logger.SanitizeValue(stepKey), "left_out", len(wt.LeftOut), "kept", len(wt.Targets))
	if len(wt.Targets) == 0 {
		return nil, &noInputsError{summary: reason}
	}
	out := &scanapp.StepTargets{Targets: wt.Targets, Refused: len(wt.LeftOut), Reason: reason, NoRedirect: noRedirect}
	if st != nil {
		out.Refused += st.Refused
		if st.Reason != "" {
			out.Reason = st.Reason + "; " + reason
		}
	}
	return out, nil
}

// splitNoRedirect is st in the parts that get their own jobs: first the targets
// whose redirects the tool may follow, then the others.
func splitNoRedirect(st *scanapp.StepTargets) []*scanapp.StepTargets {
	if st == nil || len(st.NoRedirect) == 0 || len(st.NoRedirect) == len(st.Targets) {
		return []*scanapp.StepTargets{st}
	}
	in := make(map[string]bool, len(st.NoRedirect))
	for _, t := range st.NoRedirect {
		in[t] = true
	}
	rest := *st
	rest.NoRedirect = nil
	rest.Targets = slices.DeleteFunc(slices.Clone(st.Targets), func(t string) bool { return in[t] })
	held := *st
	held.Targets = st.NoRedirect
	if len(rest.Targets) == 0 {
		return []*scanapp.StepTargets{&held}
	}
	return []*scanapp.StepTargets{&rest, &held}
}

// refuseExcludedSites moves the planned candidates that are a site the stage's
// tools are not given to the refused ones.
func (s *Service) refuseExcludedSites(ctx context.Context, tenantID shared.ID, st stage.Stage, planned, refused []hopCandidate) ([]hopCandidate, []hopCandidate, error) {
	f, ok := s.targetGate.(WebTargetFilter)
	if !ok || len(planned) == 0 || !stage.OpensSites(st.Key) {
		return planned, refused, nil
	}
	keys := make([]string, len(planned))
	for i, c := range planned {
		keys[i] = c.key
	}
	// Another tool of the stage is checked at its dispatch.
	tool := ""
	switch st.Key {
	case stage.EnumerateWebPaths:
		tool = command.DiscoveryTool
	case stage.ProbeHTTP, stage.MonitorWebContent:
		tool = stage.HTTPProbeTool
	}
	wt, err := f.FilterWebTargets(ctx, tenantID, tool, keys)
	if err != nil {
		return nil, nil, fmt.Errorf("gate derived targets: %w", err)
	}
	out := make(map[string]bool, len(wt.LeftOut))
	for _, l := range wt.LeftOut {
		if l.Whole {
			out[l.Target] = true
		}
	}
	kept := planned[:0:0]
	for _, c := range planned {
		if out[c.key] {
			c.reason = scanrun.ReasonExcluded
			refused = append(refused, c)
			continue
		}
		kept = append(kept, c)
	}
	return kept, refused, nil
}
