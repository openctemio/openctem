package ingest

// Findings across the branches that count: the default branch and the
// protected ones (docs/architecture/branch-only-findings.md, "Fixed on the
// default branch, still on a protected branch"). A whole-repository scan of
// a protected branch is trusted for that branch only: it marks that
// branch's occurrences fixed. The canonical finding resolves when no
// counting branch still has it open, and a sighting on a counting branch
// reopens what a scan closed as fixed.

import (
	"context"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// protectedBranchSettler is implemented by the postgres finding repository.
type protectedBranchSettler interface {
	AutoFixStaleBranchOccurrences(ctx context.Context, tenantID, branchID shared.ID, toolName, scanID string) ([]shared.ID, error)
	ResolveFixedOnEveryCountingBranch(ctx context.Context, tenantID, branchID shared.ID, findingIDs []shared.ID) ([]shared.ID, error)
}

// sweepBranchOccurrences marks the occurrences a full scan of br no longer
// reported as auto_fixed and returns how many it marked. When settle is set
// and br is a protected branch other than the default, the canonical
// findings whose occurrence just turned fixed there and that no counting
// branch has open any more are resolved (the organization's closing mode
// still decides: a finding it would propose or keep stays open, and the
// next default-branch evaluation handles it). settle is set only for a
// clean command-bound protocol v2 run, the same proof the default branch's
// close needs (evaluateRepoCoverage); a CI upload or an unbound report only
// marks the branch's occurrences, and the next default-branch evaluation
// closes the finding once no counting branch has it open.
func (s *Service) sweepBranchOccurrences(ctx context.Context, tenantID shared.ID, br *branch.Branch, toolName, scanID string, settle bool) (int64, error) {
	settler, ok := s.findingRepo.(protectedBranchSettler)
	if !settle || !ok || br.IsDefault() || !br.IsProtected() {
		return s.findingRepo.AutoResolveStaleBranchOccurrences(ctx, tenantID, br.ID(), toolName, scanID)
	}
	fixed, err := settler.AutoFixStaleBranchOccurrences(ctx, tenantID, br.ID(), toolName, scanID)
	if err != nil || len(fixed) == 0 {
		return int64(len(fixed)), err
	}
	closeIDs, _, _ := s.splitByClosureDecision(ctx, tenantID, fixed, vulnerability.ClosureMethodCIDefaultBranch)
	if len(closeIDs) == 0 {
		return int64(len(fixed)), nil
	}
	evCtx := vulnerability.WithTransitionEvidence(ctx, map[string]any{
		"scanner": toolName, "scan_id": scanID, evidenceBranch: br.Name(), //nolint:goconst // evidence keys, as in the other transition evidence maps
	})
	resolved, err := settler.ResolveFixedOnEveryCountingBranch(evCtx, tenantID, br.ID(), closeIDs)
	if err != nil {
		s.logger.Warn("protected branch sweep: resolve failed", "branch_id", br.ID().String(), "error", err)
		return int64(len(fixed)), nil
	}
	if len(resolved) > 0 {
		s.logger.Info("protected branch sweep: resolved findings fixed on every counting branch",
			"branch_id", br.ID().String(), "resolved", len(resolved))
		metrics.FindingsCoverageAutoResolve.WithLabelValues("repository", "resolved_on_protected_branch").Add(float64(len(resolved)))
		metrics.FindingsAutoResolved.WithLabelValues().Add(float64(len(resolved)))
	}
	return int64(len(fixed)), nil
}

// countingBranchFixedLookup finds which fingerprints belong to findings a
// scan closed as fixed (not a person) that count as exposure.
type countingBranchFixedLookup interface {
	CountingBranchFixedFingerprints(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]bool, error)
}

// branchCountsLookup tells whether a branch of the tenant counts (default or
// protected; never by name).
type branchCountsLookup interface {
	BranchCountsAsExposure(ctx context.Context, tenantID, branchID shared.ID) (bool, error)
}

// protectedOffDefault returns, among the off-default fingerprints, the ones
// sighted on a protected branch (it counts; the branch name never decides).
// A lookup that fails or is unavailable leaves the branch out: its
// sightings stay withheld (fail closed).
func (p *FindingProcessor) protectedOffDefault(ctx context.Context, tenantID shared.ID, findings []branchSighting, offDefault map[string]bool) map[string]bool {
	lookup, ok := p.repo.(branchCountsLookup)
	if !ok || len(offDefault) == 0 {
		return nil
	}
	out := make(map[string]bool)
	counts := make(map[shared.ID]bool)
	for _, fm := range findings {
		if fm.branchID == nil || !offDefault[fm.fingerprint] {
			continue
		}
		v, seen := counts[*fm.branchID]
		if !seen {
			c, err := lookup.BranchCountsAsExposure(ctx, tenantID, *fm.branchID)
			if err != nil {
				p.logger.Warn("could not tell whether the sighted branch is protected; its sightings reopen none", "error", err)
			}
			v = err == nil && c
			counts[*fm.branchID] = v
		}
		if v {
			out[fm.fingerprint] = true
		}
	}
	return out
}

// scanFixedAmong returns which of the fingerprints a scan closed as fixed
// (nil when the lookup is unavailable or fails: nothing qualifies).
func (p *FindingProcessor) scanFixedAmong(ctx context.Context, tenantID shared.ID, fingerprints []string) map[string]bool {
	lookup, ok := p.repo.(countingBranchFixedLookup)
	if !ok || len(fingerprints) == 0 {
		return nil
	}
	m, err := lookup.CountingBranchFixedFingerprints(ctx, tenantID, fingerprints)
	if err != nil {
		p.logger.Warn("could not read which findings a scan fixed; protected-branch sightings reopen none", "error", err)
		return nil
	}
	return m
}
