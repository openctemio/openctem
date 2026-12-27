package scan

// A target is always one value (pkg/onetarget; docs/architecture/
// active-probe-gate.md, "One value per target"). List builders write each
// target in the form a job carries before the checks, so exclusions,
// ownership, the act scope, zones and the approval rules read the text the
// sensor gets.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/onetarget"
)

// refuseNotOne refuses every target that is not in the form a job carries
// and returns the rest. A URL is always refused so. Other text (the name of
// a repository) passes where the list may name what is no network target
// (AllowNonNetworkTargets): the tool decides there, here when the job is
// known, else in the caller's tool gates.
func refuseNotOne(in DispatchTargetsInput, targets []string, out *DispatchTargets) []string {
	kept := make([]string, 0, len(targets))
	for _, t := range targets {
		one, err := onetarget.Of(t)
		if (err == nil && one == t) || (in.AllowNonNetworkTargets && !strings.Contains(t, "://")) {
			kept = append(kept, t)
			continue
		}
		out.Refused = append(out.Refused, notOneTarget(t))
	}
	return kept
}

func notOneTarget(t string) RefusedTarget {
	return RefusedTarget{Target: t, Reason: onetarget.ErrNotOne.Error(), Code: scopedom.RefusalNotOneTarget}
}

func isNotOne(t string) bool { return stage.ClassifyTarget(t) == stage.KindNotOne }

// filterNotOne leaves out the targets that are not one value, unless the
// tool takes no network target: it reads a repository or a cloud account,
// whatever its name.
func (s *Service) filterNotOne(ctx context.Context, tenantID shared.ID, toolName string, caps, targets []string) (kept, left []string, err error) {
	n := 0
	for _, t := range targets {
		if isNotOne(t) {
			n++
		}
	}
	if n == 0 {
		return targets, nil, nil
	}
	network, err := s.toolTakesNetworkTargets(ctx, tenantID, toolName, caps)
	if err != nil {
		return nil, nil, err
	}
	if !network {
		return targets, nil, nil
	}
	kept = make([]string, 0, len(targets)-n)
	for _, t := range targets {
		if isNotOne(t) {
			left = append(left, t)
			continue
		}
		kept = append(kept, t)
	}
	return kept, left, nil
}

// toolTakesNetworkTargets reports whether a run of the tool may be handed a
// network target. The catalog decides for the tools and capabilities it knows
// (stage.TakesNetworkKinds); a tenant tool by the target types it declares. A
// tool that does not exist, or declares nothing the platform knows, counts as
// one that does.
func (s *Service) toolTakesNetworkTargets(ctx context.Context, tenantID shared.ID, toolName string, caps []string) (bool, error) {
	if other, known := stage.TakesPathTargets(toolName, caps); known {
		return !other, nil
	}
	if strings.TrimSpace(toolName) == "" || s.toolRepo == nil {
		return true, nil
	}
	t, err := s.toolRepo.GetByName(ctx, tenantID, toolName)
	if errors.Is(err, shared.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("network target check: get tool %q: %w", toolName, err)
	}
	if t == nil || len(t.SupportedTargets) == 0 {
		return true, nil
	}
	compat, err := newTypeCompatibility(ctx, s.targetMappingRepo, t.SupportedTargets)
	if err != nil {
		return false, fmt.Errorf("network target check: %w", err)
	}
	return !compat.known || slices.ContainsFunc(stage.NetworkTypes(), func(ref asset.TypeRef) bool {
		ok, _ := compat.decide(ref)
		return ok
	}), nil
}

// notOneReason says in one line why n targets were left out.
func notOneReason(n int) string {
	return fmt.Sprintf("%d target(s): %s", n, onetarget.ErrNotOne)
}

// gateScannerOneTarget leaves them out of a single-scanner run, counted and
// named under their own reason.
func (s *Service) gateScannerOneTarget(ctx context.Context, tenantID shared.ID, scanner string, out *resolvedTargets) error {
	if scanner == "" {
		return nil // a workflow: each step decides (FilterStepTargets)
	}
	kept, left, err := s.filterNotOne(ctx, tenantID, scanner, nil, out.Targets)
	if err != nil {
		return err
	}
	out.Targets = kept
	for _, t := range left {
		out.NotOne++
		out.skipped(SkipNotOneTarget, t)
	}
	return nil
}

// gateStepOneTarget is the same for a workflow step.
func (s *Service) gateStepOneTarget(ctx context.Context, tenantID shared.ID, toolName string, out *StepTargets) error {
	if strings.TrimSpace(toolName) == "" {
		return nil // its catalog stage decides at dispatch (stage.FilterKinds)
	}
	kept, left, err := s.filterNotOne(ctx, tenantID, toolName, nil, out.Targets)
	if err != nil || len(left) == 0 {
		return err
	}
	out.Targets = kept
	out.Refused += len(left)
	if out.Reason != "" {
		out.Reason += "; "
	}
	out.Reason += notOneReason(len(left))
	if len(kept) == 0 {
		return shared.NewDomainError(codeIncompatibleTargets,
			"No target of this step can be scanned: "+out.Reason+".", shared.ErrValidation)
	}
	return nil
}

// refuseNotOneForJob is the same for a job that is known (the claim-time
// re-check): a job queued with such a target loses it.
func (s *Service) refuseNotOneForJob(ctx context.Context, in DispatchTargetsInput, kept []string, out *DispatchTargets) ([]string, error) {
	if in.Job == nil || len(kept) == 0 {
		return kept, nil
	}
	var caps []string
	if c := strings.TrimSpace(in.Job.Capability); c != "" {
		caps = []string{c}
	}
	allowed, left, err := s.filterNotOne(ctx, in.TenantID, in.Job.Tool, caps, kept)
	if err != nil {
		return nil, err
	}
	for _, t := range left {
		out.Refused = append(out.Refused, notOneTarget(t))
	}
	return allowed, nil
}

// sentForms is targets as a job carries them: what an approval covers and an
// approver reads.
func sentForms(targets []string) []string {
	if targets == nil {
		return nil
	}
	out := make([]string, len(targets))
	for i, t := range targets {
		out[i] = onetarget.OrSame(t)
	}
	return out
}

// sentAs maps a target in the form a job carries (lower case) to the
// caller's own spellings of it.
type sentAs map[string][]string

// asSent writes a system path's targets in the form a job carries. The
// caller keeps its records by its own spelling: own gives them back.
func asSent(targets []string) ([]string, sentAs) {
	out, m := make([]string, 0, len(targets)), make(sentAs, len(targets))
	for _, t := range targets {
		one, own := onetarget.OrSame(t), strings.TrimSpace(t)
		k := strings.ToLower(one)
		if slices.Contains(m[k], own) {
			out = append(out, one) // a repeated target stays: the size limit counts it
			continue
		}
		if len(m[k]) == 0 {
			out = append(out, one)
		}
		m[k] = append(m[k], own)
	}
	return out, m
}

func (m sentAs) own(targets []string) []string {
	if targets == nil {
		return nil
	}
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		if own := m[strings.ToLower(t)]; len(own) > 0 {
			out = append(out, own...)
			continue
		}
		out = append(out, t)
	}
	return out
}

func (m sentAs) ownRefused(refused []RefusedTarget) []RefusedTarget {
	if refused == nil {
		return nil
	}
	out := make([]RefusedTarget, 0, len(refused))
	for _, r := range refused {
		for _, t := range m.own([]string{r.Target}) {
			r.Target = t
			out = append(out, r)
		}
	}
	return out
}
