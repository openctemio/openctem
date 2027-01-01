package ingest

// CI runs that close findings (docs/architecture/branch-only-findings.md,
// "CI runs that close findings"). The CI service calls this once a run is
// judged, only for a run it found clean and trusted: OIDC-verified, a push
// on the default or a protected branch, every report an explicitly full
// scan that dropped nothing, no scan failure and every upload applied
// (cirun.Service.closeCoveredFindings). Here the same proof as a
// command-bound default-branch close applies per finding: the same tool and
// the same pipeline (the CI scan profile) as its last sighting, not
// reported by this run, the blinding guard, and the organization's closing
// mode.

import (
	"context"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// coverageDisabled is the outcome reason when the repository cannot close
// by coverage or the run does not qualify.
const coverageDisabled = "disabled"

// Evidence keys of a CI run's closes and proposals.
const (
	evidenceBranch  = "branch"
	evidenceScanner = "scanner"
	evidenceTool    = "tool"
	// auditMode is the audit metadata key of the mode a closing ran in.
	auditMode = "mode"
	// auditFindingIDs is the audit metadata key listing the finding ids.
	auditFindingIDs = "finding_ids"
	// auditFindingIDsTruncated says the listed ids were cut.
	auditFindingIDsTruncated = "finding_ids_truncated"
	evidenceHeld             = "held"
)

// CIRunCoverage is a judged CI run the CI service trusts to close findings.
type CIRunCoverage struct {
	TenantID     shared.ID
	RunID        shared.ID
	PipelineID   shared.ID
	RepositoryID shared.ID
	// Branch is the stored branch the run scanned: default or protected.
	Branch *branch.Branch
	// Tools are the tools the run's reports declared, each with the finding
	// sources its reports filed under.
	Tools []CIRunTool
}

// CIRunTool is one tool of a judged CI run and the finding sources its
// reports covered. A tool answers only for those sources: trivy scanning
// infrastructure code proves nothing about the dependencies it did not
// scan in this run. A tool without sources closes nothing.
type CIRunTool struct {
	Name    string
	Sources []string
}

// ciCoverageRepo is implemented by the postgres finding repository.
type ciCoverageRepo interface {
	AutoFixBranchOccurrencesNotInRun(ctx context.Context, tenantID, branchID shared.ID, toolName string, sources []string, runID shared.ID) ([]shared.ID, error)
	CIRunCoverageStaleFindings(ctx context.Context, tenantID shared.ID, q ingestreport.CIRunCoverageQuery) (stale []shared.ID, open, keptOnBranch int, err error)
	SourcesOfNewerRuns(ctx context.Context, tenantID, runID shared.ID, tool string, sources []string) ([]string, error)
	ResolveRepoCoverageStale(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]shared.ID, error)
	ResolveFixedOnEveryCountingBranch(ctx context.Context, tenantID, branchID shared.ID, findingIDs []shared.ID) ([]shared.ID, error)
}

// EvaluateCIRunCoverage marks the run's branch occurrences it no longer
// reported fixed, then closes what that proves: on a protected branch, the
// findings no counting branch has open any more; on the default branch, the
// findings whose last sighting was this pipeline (behind the blinding
// guard: a held run closes nothing and proposes every candidate to a
// person). One outcome per run, summed over its tools.
func (s *Service) EvaluateCIRunCoverage(ctx context.Context, in CIRunCoverage) CoverageOutcome {
	out := CoverageOutcome{Mode: CoverageAutoResolveEnforce, Reason: coverageEligible}
	repo, ok := s.findingRepo.(ciCoverageRepo)
	if !ok || in.Branch == nil || (!in.Branch.IsDefault() && !in.Branch.IsProtected()) || in.PipelineID.IsZero() {
		out.Reason = coverageDisabled
		return out
	}
	s.cancelStaleProposals(ctx, in.TenantID)
	br := in.Branch
	for _, t := range in.Tools {
		tool := t.Name
		if tool == "" || len(t.Sources) == 0 {
			// Nothing tells what the tool scanned: it proves nothing fixed.
			continue
		}
		// An older pipeline does not know what came since.
		newer, err := repo.SourcesOfNewerRuns(ctx, in.TenantID, in.RunID, tool, t.Sources)
		if err != nil {
			s.logger.Warn("ci run coverage: order of the runs not known", "run_id", in.RunID.String(), "error", err)
			continue
		}
		if len(newer) > 0 {
			s.logger.Info("ci run coverage: a newer run of the branch scanned this already, nothing closes", "run_id", in.RunID.String(), "tool", tool)
			if t.Sources = slices.DeleteFunc(slices.Clone(t.Sources), func(src string) bool { return slices.Contains(newer, src) }); len(t.Sources) == 0 {
				continue
			}
		}
		evCtx := vulnerability.WithTransitionEvidence(ctx, map[string]any{
			evidenceScanner: tool, "ci_run_id": in.RunID.String(), "pipeline_id": in.PipelineID.String(), evidenceBranch: br.Name(),
		})
		fixed, err := repo.AutoFixBranchOccurrencesNotInRun(ctx, in.TenantID, br.ID(), tool, t.Sources, in.RunID)
		if err != nil {
			s.logger.Warn("ci run coverage: branch sweep failed", "run_id", in.RunID.String(), "error", err)
			continue
		}
		if !br.IsDefault() {
			s.settleProtectedBranch(evCtx, in, repo, fixed, &out)
			continue
		}
		s.closeCIDefaultBranch(evCtx, in, repo, t, &out)
	}
	s.logger.Info("ci run coverage evaluated", "run_id", in.RunID.String(), "branch_default", br.IsDefault(),
		"resolved", len(out.Resolved), "proposed", len(out.Proposed), "held", out.Held, "kept_open_on_branch", out.KeptOpenOnBranch)
	return out
}

// settleProtectedBranch resolves, among the findings whose occurrence on a
// protected branch the run just marked fixed, those no counting branch has
// open; the closing mode decides per finding.
func (s *Service) settleProtectedBranch(ctx context.Context, in CIRunCoverage, repo ciCoverageRepo, fixed []shared.ID, out *CoverageOutcome) {
	if len(fixed) == 0 {
		return
	}
	closeIDs, _, _ := s.splitByClosureDecision(ctx, in.TenantID, fixed, vulnerability.ClosureMethodCIDefaultBranch)
	resolved, err := repo.ResolveFixedOnEveryCountingBranch(ctx, in.TenantID, in.Branch.ID(), closeIDs)
	if err != nil {
		s.logger.Warn("ci run coverage: protected branch resolve failed", "run_id", in.RunID.String(), "error", err)
		return
	}
	out.Resolved = append(out.Resolved, resolved...)
	if len(resolved) > 0 {
		metrics.FindingsCoverageAutoResolve.WithLabelValues("ci", "resolved_on_protected_branch").Add(float64(len(resolved)))
		metrics.FindingsAutoResolved.WithLabelValues().Add(float64(len(resolved)))
	}
}

// closeCIDefaultBranch closes the default-branch findings of one tool the
// run proved fixed, behind the blinding guard and the closing mode.
func (s *Service) closeCIDefaultBranch(ctx context.Context, in CIRunCoverage, repo ciCoverageRepo, t CIRunTool, out *CoverageOutcome) {
	tool := t.Name
	stale, open, kept, err := repo.CIRunCoverageStaleFindings(ctx, in.TenantID, ingestreport.CIRunCoverageQuery{
		RepositoryID: in.RepositoryID, ToolName: tool, Sources: t.Sources, RunID: in.RunID, PipelineID: in.PipelineID,
	})
	if err != nil {
		s.logCoverageFailure("ci run coverage: candidate query failed", err, "run_id", in.RunID.String())
		return
	}
	out.KeptOpenOnBranch += kept
	if len(stale) == 0 {
		return
	}
	held := s.coverageGuard.Holds(len(stale), open)
	var ok bool
	if stale, ok = WithoutWhatOtherToolsSee(ctx, s.findingRepo, s.logger, in.TenantID, tool, stale, !held); !ok || len(stale) == 0 {
		return
	}
	out.WouldResolve = append(out.WouldResolve, stale...)
	closeIDs, proposed, _ := s.splitByClosureDecision(ctx, in.TenantID, stale, vulnerability.ClosureMethodCIDefaultBranch)
	if held {
		// A held run closes nothing; a person decides in Ready to close.
		out.Held = true
		proposed = append(proposed, closeIDs...)
		closeIDs = nil
		metrics.FindingsCoverageAutoResolve.WithLabelValues("ci", "held").Add(float64(len(stale)))
		s.logger.Warn("ci run coverage held for review (blinding guard)", "run_id", in.RunID.String(),
			"tool_name", sanitizeIngestLogField(tool), "would_resolve", len(stale), "open", open)
	}
	if len(proposed) > 0 {
		recs := make([]vulnerability.ClosureProposalRecord, len(proposed))
		ev := map[string]any{"ci_run_id": in.RunID.String(), "pipeline_id": in.PipelineID.String(), evidenceTool: tool,
			evidenceBranch: in.Branch.Name(), evidenceHeld: held}
		at := time.Now().UTC()
		ev["observed_at"] = at.Format(time.RFC3339)
		for i, id := range proposed {
			recs[i] = vulnerability.ClosureProposalRecord{FindingID: id, Method: vulnerability.ClosureMethodCIDefaultBranch, Evidence: ev, EvidenceAt: at}
		}
		s.closureDecider().Record(ctx, in.TenantID, recs)
		out.Proposed = append(out.Proposed, proposed...)
	}
	if len(closeIDs) == 0 {
		return
	}
	resolved, err := repo.ResolveRepoCoverageStale(ctx, in.TenantID, closeIDs)
	if err != nil {
		s.logger.Warn("ci run coverage: resolve failed", "run_id", in.RunID.String(), "error", err)
		return
	}
	out.Resolved = append(out.Resolved, resolved...)
	MarkToolStopped(ctx, s.findingRepo, s.logger, in.TenantID, tool, resolved)
	metrics.FindingsCoverageAutoResolve.WithLabelValues("ci", "resolved").Add(float64(len(resolved)))
	metrics.FindingsAutoResolved.WithLabelValues().Add(float64(len(resolved)))
}
