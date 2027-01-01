package cirun

// A judged CI run closes what it proved fixed (docs/architecture/
// branch-only-findings.md, "CI runs that close findings") only when it is
// trusted for that: OIDC-verified (it exchanged a token a trust
// configuration admitted), a push, not a fork or a pull request, on a
// branch the repository stores as its default or as protected (never by
// name), every report an explicitly full scan that dropped nothing, no
// scanner failure, every upload applied and every sighting recorded. The
// per-finding proof (same tool and pipeline as the last sighting, the
// blinding guard, the closing mode) is ingest's.

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// CICoverageEvaluator closes what a trusted CI run proved fixed
// (ingest.Service).
type CICoverageEvaluator interface {
	EvaluateCIRunCoverage(ctx context.Context, in ingest.CIRunCoverage) ingest.CoverageOutcome
}

// Reasons a judged run closes nothing. They are stored on the run and shown to
// whoever may read it, so each is a fixed code that says nothing about
// another repository or organization.
const (
	ciCloseEligible      = "eligible"
	ciCloseNotVerified   = "not_verified"
	ciCloseNotPush       = "not_a_push"
	ciCloseNoPipeline    = "no_pipeline"
	ciCloseBranch        = "branch_not_counting"
	ciCloseScanFailures  = "scan_failures"
	ciCloseUploads       = "uploads_not_applied"
	ciCloseOverCap       = "findings_over_cap"
	ciCloseNoReports     = "no_reports"
	ciCloseCoverageGap   = "coverage_gap"
	ciCloseLookupFailure = "lookup_failed"
	ciCloseNoOneDefault  = "no_one_default_branch"
)

// runCloseInput is what the judge knew about the run.
type runCloseInput struct {
	scanFailures      int
	failedCaps        int
	uploadsNotApplied int
	overCap           bool
}

// ciCloseDecision returns the stored branch a judged run may close findings
// on, or why it may not.
func (s *Service) ciCloseDecision(ctx context.Context, run *cirun.Run, in runCloseInput) (*branch.Branch, string) {
	switch {
	case run.TrustConfigID == nil || run.Issuer == "":
		return nil, ciCloseNotVerified
	case run.Fork || run.PullRequest != "" || run.Branch == "":
		return nil, ciCloseNotPush
	case run.PipelineID == nil:
		return nil, ciCloseNoPipeline
	case in.scanFailures > 0 || in.failedCaps > 0:
		return nil, ciCloseScanFailures
	case in.uploadsNotApplied > 0:
		return nil, ciCloseUploads
	case in.overCap:
		return nil, ciCloseOverCap
	case run.ReportsCount == 0 || len(run.Tools) == 0:
		return nil, ciCloseNoReports
	case s.branches == nil:
		return nil, ciCloseLookupFailure
	}
	gaps, err := s.repo.RunCoverageGaps(ctx, run.TenantID, run.ID)
	if err != nil {
		return nil, ciCloseLookupFailure
	}
	if gaps > 0 {
		return nil, ciCloseCoverageGap
	}
	br, err := s.branches.GetByName(ctx, run.RepositoryAssetID, run.ReportBranch())
	if err != nil || br == nil {
		return nil, ciCloseBranch
	}
	if !br.IsDefault() && !br.IsProtected() {
		return nil, ciCloseBranch
	}
	// A protected branch goes on: the run still says what is fixed on that
	// branch. The finding itself closes only with one default branch
	// (FindingRepository.ResolveFixedOnEveryCountingBranch).
	if br.IsDefault() && s.closingOff(ctx, run.RepositoryAssetID) != "" {
		return nil, ciCloseNoOneDefault
	}
	return br, ciCloseEligible
}

// closeCoveredFindings runs once, right after the run's first verdict was
// stored. Best-effort: a failure is logged, never the verdict's. Why nothing
// closes is stored on the run.
func (s *Service) closeCoveredFindings(ctx context.Context, run *cirun.Run, in runCloseInput) {
	ev, ok := s.ingester.(CICoverageEvaluator)
	if !ok {
		return
	}
	// The tools come from the stored run: the reports it applied.
	stored, err := s.repo.GetRun(ctx, run.TenantID, run.ID)
	if err != nil || stored == nil {
		s.log.Warn("ci run close: run not readable", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		s.storeCloseRefusal(ctx, run, ciCloseLookupFailure)
		return
	}
	br, why := s.ciCloseDecision(ctx, stored, in)
	if why != ciCloseEligible {
		s.storeCloseRefusal(ctx, run, why)
	} else {
		// A run judged again may carry the reason of its earlier verdict.
		s.storeCloseRefusal(ctx, run, "")
	}
	if why == ciCloseNoOneDefault {
		s.log.Info("ci run close: the repository has no default branch or several, nothing closes", "run_id", run.ID.String(),
			"repository_id", stored.RepositoryAssetID.String())
		return
	}
	if why != ciCloseEligible {
		s.log.Debug("ci run close: not eligible", "run_id", run.ID.String(), "reason", why)
		return
	}
	tools := make([]ingest.CIRunTool, 0, len(stored.Tools))
	for _, t := range stored.Tools {
		if t.Name != "" {
			tools = append(tools, ingest.CIRunTool{Name: t.Name, Sources: t.Sources})
		}
	}
	ev.EvaluateCIRunCoverage(ctx, ingest.CIRunCoverage{
		TenantID: stored.TenantID, RunID: stored.ID, PipelineID: *stored.PipelineID,
		RepositoryID: stored.RepositoryAssetID, Branch: br, Tools: tools,
	})
}

// storeCloseRefusal records why the run closes nothing ("" when it may).
func (s *Service) storeCloseRefusal(ctx context.Context, run *cirun.Run, reason string) {
	if err := s.repo.SetCloseRefusal(ctx, run.TenantID, run.ID, reason); err != nil {
		s.log.Warn("ci run close: reason not stored", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
	}
}
