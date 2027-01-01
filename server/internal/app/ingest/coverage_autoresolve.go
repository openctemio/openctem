package ingest

// Coverage-scoped auto-resolve for non-repository findings.
//
// The report-level auto-resolve (CommitV2Report, Ingest step 3) only runs for
// a full scan of a repository's default branch, so a host/web finding (nuclei,
// trivy image, ...) is never closed by a later scan that no longer reports it.
// This closes that gap, conservatively: a finding is closed only when a scan
// command that ran the same tool (and the same scan profile) COMPLETED with
// full coverage of the finding's asset and did not report it. A failed,
// canceled, expired or partial run, a segmented report committed without a
// verified manifest, a report that does not declare
// coverage_type "full" (an absent value is not full), a report with rejected items, an asset the
// run never reached, or a finding whose last sighting cannot be tied to a run
// of the same profile: none of them close anything.
//
// The decision is made once both halves are known — the command is completed
// AND every report filed under it is completed — so it is evaluated from both
// ends (command completion, report finalize); whichever comes second decides.
//
// Mode (INGEST_COVERAGE_AUTO_RESOLVE) is the platform ceiling: off, dry_run
// (the default: log, metric and a "would resolve" audit entry, no state
// change) or enforce (alias tenant): act per the organization's closing mode
// and the tier rule (closure_mode.go).

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/openctemio/contract/outcome"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// CoverageAutoResolveMode is how coverage-scoped auto-resolve acts.
type CoverageAutoResolveMode string

const (
	CoverageAutoResolveOff     CoverageAutoResolveMode = "off"
	CoverageAutoResolveDryRun  CoverageAutoResolveMode = "dry_run"
	CoverageAutoResolveEnforce CoverageAutoResolveMode = "enforce"
)

// ParseCoverageAutoResolveMode reads the configured mode. "tenant" is an
// alias of "enforce" (follow the organization's closing mode). Anything else
// that is not "off" is dry_run: an unknown value must never start closing
// findings.
func ParseCoverageAutoResolveMode(v string) CoverageAutoResolveMode {
	switch CoverageAutoResolveMode(strings.ToLower(strings.TrimSpace(v))) {
	case CoverageAutoResolveOff:
		return CoverageAutoResolveOff
	case CoverageAutoResolveEnforce, "tenant":
		return CoverageAutoResolveEnforce
	default:
		return CoverageAutoResolveDryRun
	}
}

// isCoverageCommandType: the command types whose completed full-coverage run
// may close findings by absence: scans, and Tenable.sc scans launched through
// the connector (RFC-047). A connector_sync never does (a pull window proves
// nothing about absence).
func isCoverageCommandType(t string) bool {
	return t == string(command.CommandTypeScan) || t == string(command.CommandTypeConnectorScan)
}

// IsCoverageCommandType is isCoverageCommandType for the command handler.
func IsCoverageCommandType(t string) bool { return isCoverageCommandType(t) }

// coverageRepo is implemented by the postgres finding repository. Optional: a
// finding repository without it (tests, mocks) disables the feature.
type coverageRepo interface {
	CommandCoverage(ctx context.Context, tenantID, commandID shared.ID) (*ingestreport.CommandCoverage, error)
	CoverageStaleFindings(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery) (stale []shared.ID, open int, err error)
	ResolveCoverageStale(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]shared.ID, error)
}

// Coverage decision reasons (metric label values; keep the set small).
const (
	coverageEligible            = "eligible"
	coverageNotScanCommand      = "not_scan_command"
	coverageCommandNotCompleted = "command_not_completed"
	coverageNonZeroExit         = "nonzero_exit"
	coverageRunStopped          = "run_stopped"
	coverageNoReports           = "no_reports"
	coverageReportsPending      = "reports_pending"
	coverageIntegrity           = "integrity_unverified"
	coverageReportNotCompleted  = "report_failed"
	coverageRejectedItems       = "report_rejected_items"
	coveragePartial             = "partial_coverage"
	coverageUndeclared          = "coverage_undeclared"
	coverageTruncated           = "truncated_result"
	coverageRepositoryScan      = "repository_scan"
	coverageNotRepositoryScan   = "not_repository_scan"
	coverageNotDefaultBranch    = "not_default_branch"
	coverageNoOneDefault        = "no_one_default_branch"
	coverageToolMismatch        = "tool_ambiguous"
	coverageReservedTool        = "reserved_tool"
	coverageNoCoveredAssets     = "no_covered_assets"
	coverageUncoveredTargets    = "uncovered_targets"
	coverageReportRanAgain      = "report_ran_again"
)

// coverageDecision is the pure verdict on one command's run.
type coverageDecision struct {
	reason string
	query  ingestreport.CoverageQuery
	// perTarget: the run is not clean on every target, but its result
	// accounts for each one (target_outcomes), so coverage is decided per
	// target (coverage_targets.go).
	perTarget bool
}

func (d coverageDecision) eligible() bool { return d.reason == coverageEligible }

// decideCoverage says whether a command's run proves coverage of non-repository
// assets, and of what.
func decideCoverage(c *ingestreport.CommandCoverage) coverageDecision {
	return decideRunCoverage(c, false)
}

// decideRepoCoverage is decideCoverage for a repository run: every report must
// be an explicitly full scan of a default branch.
func decideRepoCoverage(c *ingestreport.CommandCoverage) coverageDecision {
	return decideRunCoverage(c, true)
}

// reportsLost says why what a run did not report proves nothing: a report of it
// could not be saved, or was saved later than newer scans may have looked
// (docs/specs/failed-report-runs-again.md). "" when neither.
func reportsLost(c *ingestreport.CommandCoverage) string {
	why := ""
	if c == nil {
		return why
	}
	for _, r := range c.Reports {
		if r.State == protov2.StateFailed {
			return coverageReportNotCompleted
		}
		if r.RanAgain {
			why = coverageReportRanAgain
		}
	}
	return why
}

// decideRunCoverage says whether a command's run proves coverage, and of what.
// The run must have completed with exit code 0 and every report must have
// completed with nothing rejected, quarantined or in error: a scanner that
// failed, crashed or dropped results proves nothing about what it did not
// report.
//
//nolint:cyclop,gocognit // a flat list of independent refusals, each with its reason
func decideRunCoverage(c *ingestreport.CommandCoverage, repo bool) coverageDecision {
	if c == nil || !isCoverageCommandType(c.CommandType) {
		return coverageDecision{reason: coverageNotScanCommand}
	}
	if c.CommandStatus != string(command.CommandStatusCompleted) {
		return coverageDecision{reason: coverageCommandNotCompleted}
	}
	// A run that exited non-zero, was killed or that the sensor says it
	// stopped proves nothing, whatever its reports claim (research/467 F6:
	// older sensors deliver a budget-killed run as full coverage).
	if stopped, why := command.RunStopped(c.Result); stopped {
		if why == command.StopNonZeroExit {
			return coverageDecision{reason: coverageNonZeroExit}
		}
		return coverageDecision{reason: coverageRunStopped}
	}
	// A run that left some targets uncovered still proves the others when
	// its result says how every target ended (not for repository runs,
	// which cover one branch as a whole).
	_, perTarget := resultTargetOutcomes(c.Result)
	perTarget = perTarget && !repo
	if !perTarget && resultLeftTargetsUncovered(c.Result) {
		return coverageDecision{reason: coverageUncoveredTargets}
	}
	// A result cut short (deadline, disk, cap) cannot prove that what it
	// does not report is gone, whatever coverage_type its reports declare.
	if command.ResultTruncated(c.Result) {
		return coverageDecision{reason: coverageTruncated}
	}
	if len(c.Reports) == 0 {
		return coverageDecision{reason: coverageNoReports}
	}
	if why := reportsLost(c); why != "" {
		return coverageDecision{reason: why}
	}

	q := ingestreport.CoverageQuery{ProfileID: c.ProfileID}
	seenAssets := map[shared.ID]struct{}{}
	templates, templatesSet := "", false
	for _, r := range c.Reports {
		switch r.State {
		case protov2.StateCompleted:
		case protov2.StateFailed, protov2.StateExpired:
			return coverageDecision{reason: coverageReportNotCompleted}
		default:
			return coverageDecision{reason: coverageReportsPending}
		}
		// A segmented report committed without a verified manifest (older
		// SDKs) is not proof that nothing is missing; one segment is
		// complete by construction.
		if r.Integrity != protov2.IntegritySingle && r.Integrity != protov2.IntegrityManifest {
			return coverageDecision{reason: coverageIntegrity}
		}
		for _, o := range r.SegmentOutcomes {
			if o.RejectedFindings > 0 || o.QuarantinedFindings > 0 || o.RejectedAssets > 0 ||
				o.QuarantinedAssets > 0 || len(o.Errors) > 0 || o.ErrorsTruncated {
				return coverageDecision{reason: coverageRejectedItems}
			}
		}
		var header V2Header
		if len(r.Header) > 0 {
			_ = json.Unmarshal(r.Header, &header)
		}
		if repo {
			// A repository run closes default-branch findings only for a scan
			// of a default branch (the coverage check below applies to both).
			if header.Metadata.Branch == nil {
				return coverageDecision{reason: coverageNotRepositoryScan}
			}
			if !header.Metadata.Branch.IsDefaultBranch {
				return coverageDecision{reason: coverageNotDefaultBranch}
			}
			name := header.Metadata.Branch.Name
			if q.Branch != "" && name != q.Branch {
				// Two branches in one run: neither was covered as a whole.
				return coverageDecision{reason: coverageNotDefaultBranch}
			}
			q.Branch = name
		} else if header.Metadata.Branch != nil {
			// Repository scans have their own (default-branch) evaluation.
			return coverageDecision{reason: coverageRepositoryScan}
		}
		// Only an explicit "full" proves coverage. An absent coverage_type is
		// not full (CTIS spec 4.5), the same as the report-level path
		// (Input.ShouldAutoResolve): a sensor that does not say it covered
		// everything closes nothing.
		switch string(header.Metadata.CoverageType) {
		case string(CoverageTypeFull):
		case "":
			return coverageDecision{reason: coverageUndeclared}
		case string(CoverageTypePartial):
			// The result must say what was left out. A partial run whose
			// result names nothing left something out that is not known.
			if !perTarget || !partialExplained(c.Result) {
				return coverageDecision{reason: coveragePartial}
			}
		default:
			return coverageDecision{reason: coveragePartial}
		}
		tool := strings.TrimSpace(r.ToolName)
		switch {
		case tool == "":
			return coverageDecision{reason: coverageToolMismatch}
		case q.ToolName == "":
			q.ToolName = tool
		case q.ToolName != tool:
			return coverageDecision{reason: coverageToolMismatch}
		}
		q.SeenScanIDs = append(q.SeenScanIDs, r.ReportID)
		// The template release of the run: one value across its reports,
		// else unknown.
		_, d := reportTemplateRelease(header.Tool)
		d = vulnerability.SanitizeTemplateDigest(d)
		switch {
		case !templatesSet:
			templates, templatesSet = d, true
		case templates != d:
			templates = ""
		}
		for _, a := range r.TouchedAssetIDs {
			if _, dup := seenAssets[a]; !dup {
				seenAssets[a] = struct{}{}
				q.AssetIDs = append(q.AssetIDs, a)
			}
		}
	}
	if _, reserved := reservedAutoResolveTools[strings.ToLower(q.ToolName)]; reserved {
		return coverageDecision{reason: coverageReservedTool}
	}
	// A repository run must name its repository. A network run that found
	// nothing names no asset: the evaluator takes the covered assets from the
	// command's targets (coveredRunAssets).
	if repo && len(q.AssetIDs) == 0 {
		return coverageDecision{reason: coverageNoCoveredAssets}
	}
	q.TemplatesDigest = templates
	return coverageDecision{reason: coverageEligible, query: q, perTarget: perTarget}
}

// partialExplained reports whether a result names what a partial run did not
// cover: a target that is not done, or a gap, unreached or refused entry.
func partialExplained(raw json.RawMessage) bool {
	outcomes, _ := resultTargetOutcomes(raw)
	for _, o := range outcomes {
		if o.State != outcome.Done || o.Class != "" {
			return true
		}
	}
	return resultLeftTargetsUncovered(raw)
}

// resultLeftTargetsUncovered reports whether a command result says the
// sensor did not fully cover every target it was given: hosts it gave up or
// that blocked it (coverage_gaps), targets it could not reach
// (unreached_targets) and targets its local policy refused
// (refused_targets). A host with a gap is never read as "no findings": the
// report header may still say coverage_type "full" and the host may still
// count as touched (an asset record, some findings), so a finding the run
// did not repeat there proves nothing. The run then closes nothing (fail
// closed); a result that cannot be parsed is not trusted either.
func resultLeftTargetsUncovered(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var r struct {
		Metadata struct {
			RefusedTargets      []json.RawMessage `json:"refused_targets"`
			RefusedTargetsTotal int               `json:"refused_targets_total"`
			CoverageGaps        []json.RawMessage `json:"coverage_gaps"`
			CoverageGapsTotal   int               `json:"coverage_gaps_total"`
			UnreachedTargets    []json.RawMessage `json:"unreached_targets"`
			UnreachedTotal      int               `json:"unreached_targets_total"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		var probe map[string]json.RawMessage
		if json.Unmarshal(raw, &probe) != nil {
			return false // not an object: no metadata to read (the exit code rule still applies)
		}
		_, has := probe["metadata"]
		return has // a metadata block in an unexpected shape is not trusted
	}
	m := r.Metadata
	return m.CoverageGapsTotal > 0 || len(m.CoverageGaps) > 0 ||
		m.UnreachedTotal > 0 || len(m.UnreachedTargets) > 0 ||
		m.RefusedTargetsTotal > 0 || len(m.RefusedTargets) > 0
}

// coverageReceiptIncomplete: the run's receipt is missing or past its
// action cap, so it cannot prove what the run did not report; nothing closes.
const coverageReceiptIncomplete = "receipt_incomplete"

// coverageError: the evaluation could not complete; nothing closes.
const coverageError = "error"

// coverageCandidateError is the outcome reason of a failed candidate query.
func coverageCandidateError(err error) string {
	if errors.Is(err, ingestreport.ErrReceiptIncomplete) {
		return coverageReceiptIncomplete
	}
	return coverageError
}

// logCoverageFailure logs why nothing closes. An error, not a warning: while
// it lasts every run ends like this, and no finding closes. A receipt that is
// not complete is an ordinary state of one run.
func (s *Service) logCoverageFailure(msg string, err error, args ...any) {
	args = append(args, "reason", coverageCandidateError(err), "error", logger.SanitizeError(err))
	if errors.Is(err, ingestreport.ErrReceiptIncomplete) {
		s.logger.Warn(msg, args...)
		return
	}
	s.logger.Error(msg, args...)
}

// CoverageOutcome is what one evaluation did.
type CoverageOutcome struct {
	Mode         CoverageAutoResolveMode
	Reason       string
	WouldResolve []shared.ID
	Resolved     []shared.ID
	// TemplateDrift are the candidates whose last sighting ran other
	// template content than this run (research/18 O6): not proven fixed,
	// marked stale (NotObserved, observation_state) in enforce mode.
	TemplateDrift []shared.ID
	NotObserved   []shared.ID
	// NotRechecked counts the findings the run did not report that stay open
	// because it did not repeat the check that found them.
	NotRechecked int
	// Proposed are the candidates the organization's closing mode and the
	// tier rule send to a person instead of closing (enforce only).
	Proposed []shared.ID
	Held     bool
	// KeptOpenOnBranch counts the findings this run would have closed that
	// stay open because a protected branch still has them open (fixed on
	// the default branch, still on a release line).
	KeptOpenOnBranch int
	// resolveAudited: the closing queued its audit entry in its transaction.
	resolveAudited bool
}

// notRecheckedRepo is implemented by the postgres finding repository.
type notRecheckedRepo interface {
	CoverageKeptFindings(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery) (map[string][]shared.ID, error)
	NoteNotRechecked(ctx context.Context, tenantID shared.ID, kept map[string][]shared.ID) error
}

// keptNotRechecked counts the findings the run leaves open because it did not
// repeat their check and, with note, says so on their timelines. A failure is
// logged: the findings stay open either way.
func (s *Service) keptNotRechecked(ctx context.Context, tenantID, commandID shared.ID, q ingestreport.CoverageQuery, note bool) int {
	repo, ok := s.findingRepo.(notRecheckedRepo)
	if !ok {
		return 0
	}
	kept, err := repo.CoverageKeptFindings(ctx, tenantID, q)
	if err == nil && note {
		err = repo.NoteNotRechecked(ctx, tenantID, kept)
	}
	if err != nil {
		s.logCoverageFailure("coverage auto-resolve: findings that were not checked again could not be noted", err,
			"command_id", commandID.String())
	}
	n := 0
	for why, ids := range kept {
		n += len(ids)
		s.logger.Info("coverage auto-resolve: findings stay open, the run did not repeat their check",
			"command_id", commandID.String(), "reason", why, "count", len(ids))
	}
	if n > 0 {
		metrics.FindingsCoverageAutoResolve.WithLabelValues("coverage", "not_rechecked").Add(float64(n))
	}
	return n
}

// assumedPathRepo is implemented by the postgres finding repository.
type assumedPathRepo interface {
	NoteAssumedPath(ctx context.Context, tenantID, commandID shared.ID, ids []shared.ID) error
}

// noteAssumedPath says on the timelines of the findings the run closed or
// proposed that an unrecorded network path was taken as direct.
func (s *Service) noteAssumedPath(ctx context.Context, tenantID, commandID shared.ID, out CoverageOutcome) {
	repo, ok := s.findingRepo.(assumedPathRepo)
	if !ok {
		return
	}
	if err := repo.NoteAssumedPath(ctx, tenantID, commandID, slices.Concat(out.Resolved, out.Proposed)); err != nil {
		s.logger.Warn("coverage auto-resolve: an assumed network path could not be noted",
			"command_id", commandID.String(), "error", logger.SanitizeError(err))
	}
}

// templateDriftRepo is implemented by the postgres finding repository.
type templateDriftRepo interface {
	TemplateDriftedFindings(ctx context.Context, tenantID shared.ID, ids []shared.ID, runDigest string) ([]shared.ID, error)
	MarkCoverageNotObserved(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]shared.ID, error)
}

// secretNotObservedRepo is implemented by the postgres finding repository. A
// leaked secret is not closed by a scan that stops seeing it (removing it from
// the branch does not revoke it); it is marked stale, with a timeline entry,
// until it is rotated and a person verifies that.
type secretNotObservedRepo interface {
	MarkCoverageSecretsNotObserved(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery) ([]shared.ID, error)
}

type repoSecretNotObservedRepo interface {
	MarkRepoCoverageSecretsNotObserved(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery) ([]shared.ID, error)
}

// markSecretsNotObserved marks the secrets of a covered run that it did not
// report stale (never resolved). A failure is logged and leaves them open.
func (s *Service) markSecretsNotObserved(ctx context.Context, tenantID, commandID shared.ID, q ingestreport.CoverageQuery, repoPath bool) []shared.ID {
	var (
		marked []shared.ID
		err    error
	)
	if repoPath {
		r, ok := s.findingRepo.(repoSecretNotObservedRepo)
		if !ok {
			return nil
		}
		marked, err = r.MarkRepoCoverageSecretsNotObserved(ctx, tenantID, q)
	} else {
		r, ok := s.findingRepo.(secretNotObservedRepo)
		if !ok {
			return nil
		}
		marked, err = r.MarkCoverageSecretsNotObserved(ctx, tenantID, q)
	}
	if err != nil {
		s.logger.Warn("coverage auto-resolve: marking secrets not observed failed", "command_id", commandID.String(), "error", err)
		return nil
	}
	if len(marked) > 0 {
		metrics.FindingsCoverageAutoResolve.WithLabelValues("secret", "not_observed").Add(float64(len(marked)))
	}
	return marked
}

// splitTemplateDrift separates, from the stale candidates, those whose last
// sighting recorded a template release other than the run's. A lookup
// error keeps every candidate open (fail closed): ok is false.
func (s *Service) splitTemplateDrift(ctx context.Context, tenantID shared.ID, stale []shared.ID, runDigest string) (resolvable, drifted []shared.ID, ok bool) {
	repo, has := s.findingRepo.(templateDriftRepo)
	if !has {
		return stale, nil, true
	}
	drifted, err := repo.TemplateDriftedFindings(ctx, tenantID, stale, runDigest)
	if err != nil {
		s.logger.Warn("coverage auto-resolve: template drift check failed; nothing closed", "error", err)
		return nil, nil, false
	}
	if len(drifted) == 0 {
		return stale, nil, true
	}
	skip := make(map[shared.ID]struct{}, len(drifted))
	for _, id := range drifted {
		skip[id] = struct{}{}
	}
	resolvable = make([]shared.ID, 0, len(stale)-len(drifted))
	for _, id := range stale {
		if _, d := skip[id]; !d {
			resolvable = append(resolvable, id)
		}
	}
	return resolvable, drifted, true
}

// SetCoverageAutoResolve sets the mode and the blinding guard (the same guard
// a v2 commit applies: a run that would close too many of the open findings at
// once is held for review).
func (s *Service) SetCoverageAutoResolve(mode CoverageAutoResolveMode, guard BlindingGuard) {
	s.coverageMode = mode
	s.coverageGuard = guard
}

func (s *Service) coverageAutoResolveMode() CoverageAutoResolveMode {
	if s.coverageMode == "" {
		return CoverageAutoResolveDryRun
	}
	return s.coverageMode
}

// EvaluateCommandCoverage decides, for one scan command, whether its run
// proves that open findings of its tool on the assets it covered are gone, and
// acts per the mode. Safe to call repeatedly and from both ends (command
// completion, report finalize): until both are done it does nothing, and an
// enforce run only ever closes still-open findings.
//
// A repository run (default-branch reports) is evaluated by
// evaluateRepoCoverage instead, whatever the coverage mode: repository
// findings have always been closed by a covered default-branch scan.
func (s *Service) EvaluateCommandCoverage(ctx context.Context, tenantID, commandID shared.ID) CoverageOutcome {
	mode := s.coverageAutoResolveMode()
	out := CoverageOutcome{Mode: mode}
	repo, ok := s.findingRepo.(coverageRepo)
	if !ok || tenantID.IsZero() || commandID.IsZero() {
		out.Reason = "disabled"
		return out
	}

	cov, err := repo.CommandCoverage(ctx, tenantID, commandID)
	if err != nil {
		s.logCoverageFailure("coverage auto-resolve: could not load the command's run", err, "command_id", commandID.String())
		out.Reason = coverageError
		return out
	}
	// The held findings its reports sighted again on a host its result does
	// not name as throttled are released, and the findings its reports
	// sighted first on a host it names are held (held.go), whatever the
	// coverage mode.
	s.releaseRunFindings(ctx, tenantID, commandID, cov)
	s.holdRunFindings(ctx, tenantID, commandID, cov.Result, "")
	// Everything below reads what the run did not report.
	if why := reportsLost(cov); why != "" {
		out.Reason = why
		metrics.CoverageAutoResolveEvaluations.WithLabelValues(string(mode), out.Reason).Inc()
		s.logger.Info("coverage auto-resolve: a report of the run was not saved in time, nothing closes",
			"command_id", commandID.String(), "reason", why)
		return out
	}
	// A finished filtered resolution marks the names it did not report
	// (wildcard_dns.go), whatever the coverage mode.
	s.evaluateWildcardDNS(ctx, tenantID, commandID, cov)
	// The per-branch occurrence sweep of a bound run, whatever the coverage
	// mode: only a run that ended by itself sweeps (branch_sweep.go).
	s.sweepRunBranchOccurrences(ctx, tenantID, commandID, cov)
	// A connector scan of a network scanner closes only by per-host
	// evidence (va_evidence.go), never by the run-wide rule below.
	if tool, ok := isVAEvidenceRun(cov); ok {
		return s.evaluateVARescan(ctx, tenantID, commandID, cov, tool)
	}
	d := decideCoverage(cov)
	if d.reason == coverageRepositoryScan {
		return s.evaluateRepoCoverage(ctx, tenantID, commandID, cov, s.coverageGuard)
	}
	if mode == CoverageAutoResolveOff {
		out.Reason = "disabled"
		return out
	}
	out.Reason = d.reason
	if d.eligible() && !s.sensorsDeclareTool(ctx, cov, d.query.ToolName) {
		out.Reason = coverageToolMismatch
	}
	if out.Reason == coverageEligible {
		// A report "touches" every existing asset it names, also the ones its
		// command does not cover (they are only marked seen). Absence of a
		// finding proves something only on the assets the command was sent to
		// scan, so a sensor cannot close findings elsewhere by naming them.
		//
		// The assets with open findings of the tool that a covered target
		// reaches count too, also when this run reported nothing on them:
		// that is what "the same check looked again and found nothing" is.
		d.query.AssetIDs = s.coveredRunAssets(ctx, tenantID, commandID, d.query.ToolName, cov.Result, d.query.AssetIDs)
		if len(d.query.AssetIDs) == 0 {
			out.Reason = coverageNoCoveredAssets
		}
	}
	metrics.CoverageAutoResolveEvaluations.WithLabelValues(string(mode), out.Reason).Inc()
	if out.Reason != coverageEligible {
		s.logger.Debug("coverage auto-resolve: not eligible", "command_id", commandID.String(), "reason", out.Reason)
		return out
	}

	// Every move below writes its timeline entry with the scan behind it.
	ctx = vulnerability.WithTransitionEvidence(ctx, map[string]any{
		"scanner": d.query.ToolName, "scan_id": commandID.String(), "profile_id": d.query.ProfileID,
	})
	d.query.CommandID = commandID
	d.query.CoveredTargets = coveredTargets(s.bindingFromCommandID(ctx, tenantID, &commandID).Targets, cov.Result)
	d.query.KeepInformational = s.infoMatchesRouted(ctx, tenantID, d.query.ToolName)
	stale, open, err := repo.CoverageStaleFindings(ctx, tenantID, d.query)
	if err != nil {
		out.Reason = coverageCandidateError(err)
		s.logCoverageFailure("coverage auto-resolve: candidate query failed", err, "command_id", commandID.String())
		return out
	}
	out.NotRechecked = s.keptNotRechecked(ctx, tenantID, commandID, d.query, mode == CoverageAutoResolveEnforce)
	if mode == CoverageAutoResolveEnforce {
		out.NotObserved = append(out.NotObserved, s.markSecretsNotObserved(ctx, tenantID, commandID, d.query, false)...)
		s.cancelStaleProposals(ctx, tenantID)
	}
	if len(stale) == 0 {
		s.recordCoverageReceipt(ctx, tenantID, commandID, d.query, out, false)
		return out
	}
	out.Held = s.coverageGuard.Holds(len(stale), open)
	resolvable, drifted, ok := s.splitTemplateDrift(ctx, tenantID, stale, d.query.TemplatesDigest)
	if !ok {
		out.Reason = coverageError
		return out
	}
	if resolvable, ok = WithoutWhatOtherToolsSee(ctx, s.findingRepo, s.logger, tenantID, d.query.ToolName, resolvable,
		mode == CoverageAutoResolveEnforce && !out.Held); !ok {
		out.Reason = coverageError
		return out
	}
	if len(resolvable) == 0 && len(drifted) == 0 {
		// Another tool still sees each of them.
		out.Held = false
		s.recordCoverageReceipt(ctx, tenantID, commandID, d.query, out, false)
		return out
	}
	out.WouldResolve, out.TemplateDrift = resolvable, drifted
	stale = resolvable

	logArgs := []any{
		"command_id", commandID.String(), "tool_name", sanitizeIngestLogField(d.query.ToolName),
		"profile_id", d.query.ProfileID, "covered_assets", len(d.query.AssetIDs),
		"would_resolve", len(stale), "template_drift", len(drifted), "open", open, "held", out.Held, "mode", string(mode),
	}
	switch {
	case out.Held:
		metrics.FindingsCoverageAutoResolve.WithLabelValues(string(mode), "held").Add(float64(len(stale)))
		s.logger.Warn("coverage auto-resolve held for review (blinding guard)", logArgs...)
		if mode == CoverageAutoResolveEnforce {
			// A held run closes nothing; a person decides in Ready to close.
			// The organization's closing mode still applies: off proposes
			// nothing, and what it would close or propose is proposed.
			closeIDs, proposed, _ := s.splitByClosureDecision(ctx, tenantID, stale, vulnerability.ClosureMethodCoveredScan)
			out.Proposed = s.proposeClosures(ctx, tenantID, commandID, cov, d.query, append(closeIDs, proposed...), true, vulnerability.ClosureMethodCoveredScan)
		}
	case mode == CoverageAutoResolveDryRun:
		metrics.FindingsCoverageAutoResolve.WithLabelValues(string(mode), "would_resolve").Add(float64(len(stale)))
		s.logger.Info("coverage auto-resolve (dry run): would resolve findings", logArgs...)
	default:
		if len(drifted) > 0 {
			// Template drift: the run's absence proves nothing; the finding
			// is stale, not fixed, until a new sighting re-baselines it.
			if dr, ok := s.findingRepo.(templateDriftRepo); ok {
				marked, err := dr.MarkCoverageNotObserved(ctx, tenantID, drifted)
				if err != nil {
					s.logger.Warn("coverage auto-resolve: marking template-drifted findings stale failed", append(logArgs, "error", err)...)
				} else {
					out.NotObserved = append(out.NotObserved, marked...)
					metrics.FindingsCoverageAutoResolve.WithLabelValues(string(mode), "not_observed").Add(float64(len(marked)))
				}
			}
		}
		// The organization's closing mode and the tier rule decide per
		// finding: close, propose to a person, or keep.
		var proposed []shared.ID
		stale, proposed, _ = s.splitByClosureDecision(ctx, tenantID, stale, vulnerability.ClosureMethodCoveredScan)
		out.Proposed = s.proposeClosures(ctx, tenantID, commandID, cov, d.query, proposed, false, vulnerability.ClosureMethodCoveredScan)
		if len(out.Proposed) > 0 {
			metrics.FindingsCoverageAutoResolve.WithLabelValues(string(mode), "proposed").Add(float64(len(out.Proposed)))
		}
		cctx, audited := s.withClosingEntry(ctx, tenantID, func(ids []shared.ID) auditapp.AuditEvent {
			return coverageEvent(commandID, d.query, out, open, audit.ActionIngestCoverageAutoResolved, ids, "resolved")
		})
		resolved, err := repo.ResolveCoverageStale(cctx, tenantID, stale)
		if err != nil {
			s.logger.Warn("coverage auto-resolve failed", append(logArgs, "error", err)...)
			return out
		}
		out.Resolved = resolved
		MarkToolStopped(ctx, s.findingRepo, s.logger, tenantID, d.query.ToolName, resolved)
		out.resolveAudited = audited && len(resolved) > 0
		metrics.FindingsCoverageAutoResolve.WithLabelValues(string(mode), "resolved").Add(float64(len(resolved)))
		s.logger.Info("coverage auto-resolve: resolved findings", append(logArgs, "resolved", len(resolved), "proposed", len(out.Proposed))...)
	}
	s.noteAssumedPath(ctx, tenantID, commandID, out)
	s.auditCoverageAutoResolve(ctx, tenantID, commandID, d.query, out, open)
	s.recordCoverageReceipt(ctx, tenantID, commandID, d.query, out, false)
	return out
}

// repoCoverageRepo is implemented by the postgres finding repository.
type repoCoverageRepo interface {
	RepoCoverageStaleFindings(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery) (stale []shared.ID, open, keptOnBranch int, err error)
	ResolveRepoCoverageStale(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]shared.ID, error)
}

// defaultBranchLookup is implemented by the postgres finding repository.
type defaultBranchLookup interface {
	ReposWithoutOneDefaultBranch(ctx context.Context, tenantID shared.ID, repositoryIDs []shared.ID) ([]shared.ID, error)
}

// evaluateRepoCoverage is the only way a scan closes default-branch
// (repository) findings (research 18 F3). It needs:
//   - a run bound to a command (a report without one, a CI or tenant upload,
//     never closes anything: owner decision O11);
//   - the command completed with exit code 0 and every report completed with
//     nothing rejected, quarantined or in error;
//   - every report an explicitly full scan of a default branch, of one tool
//     the reporting sensors declare;
//   - candidates on assets the command covers, that the tool last saw under
//     the same scan profile (the ruleset did not change) and that no other
//     tool still sees (several_tools.go);
//   - the blinding guard.
//
// It always enforces (the coverage mode governs non-repository findings
// only), but the organization's closing mode still decides per finding:
// close, propose (method ci_default_branch) or keep. Safe to run repeatedly: the UPDATE re-checks every condition.
func (s *Service) evaluateRepoCoverage(ctx context.Context, tenantID, commandID shared.ID, cov *ingestreport.CommandCoverage, guard BlindingGuard) CoverageOutcome {
	out := CoverageOutcome{Mode: CoverageAutoResolveEnforce}
	repo, ok := s.findingRepo.(repoCoverageRepo)
	if !ok {
		out.Reason = "disabled"
		return out
	}
	d := decideRepoCoverage(cov)
	out.Reason = d.reason
	if d.eligible() && !s.sensorsDeclareTool(ctx, cov, d.query.ToolName) {
		out.Reason = coverageToolMismatch
	}
	if out.Reason == coverageEligible {
		d.query.AssetIDs = s.coveredByCommand(ctx, tenantID, &commandID, d.query.AssetIDs)
		if len(d.query.AssetIDs) == 0 {
			out.Reason = coverageNoCoveredAssets
		}
	}
	if l, ok := s.findingRepo.(defaultBranchLookup); ok && out.Reason == coverageEligible {
		// Without one default branch, absence proves no fix.
		if unclear, err := l.ReposWithoutOneDefaultBranch(ctx, tenantID, d.query.AssetIDs); err != nil || len(unclear) == len(d.query.AssetIDs) {
			out.Reason = coverageNoOneDefault
		}
		if out.Reason != coverageEligible {
			s.logger.Info("repository auto-resolve: the repository has no default branch or several, nothing closes", "command_id", commandID.String())
		}
	}
	metrics.CoverageAutoResolveEvaluations.WithLabelValues("repository", out.Reason).Inc()
	if out.Reason != coverageEligible {
		s.logger.Debug("repository auto-resolve: not eligible", "command_id", commandID.String(), "reason", out.Reason)
		return out
	}

	// Every move below writes its timeline entry with the scan behind it.
	ctx = vulnerability.WithTransitionEvidence(ctx, map[string]any{
		"scanner": d.query.ToolName, "scan_id": commandID.String(), "profile_id": d.query.ProfileID,
	})
	d.query.CommandID = commandID
	stale, open, kept, err := repo.RepoCoverageStaleFindings(ctx, tenantID, d.query)
	if err != nil {
		out.Reason = coverageCandidateError(err)
		s.logCoverageFailure("repository auto-resolve: candidate query failed", err, "command_id", commandID.String())
		return out
	}
	out.KeptOpenOnBranch = kept
	if kept > 0 {
		// Fixed on the default branch, still open on a protected branch:
		// the canonical finding stays open until that branch is fixed too.
		metrics.FindingsCoverageAutoResolve.WithLabelValues("repository", "kept_open_on_branch").Add(float64(kept))
		s.logger.Info("repository auto-resolve: findings kept open by a protected branch",
			"command_id", commandID.String(), "kept_open_on_branch", kept)
	}
	out.NotObserved = append(out.NotObserved, s.markSecretsNotObserved(ctx, tenantID, commandID, d.query, true)...)
	s.cancelStaleProposals(ctx, tenantID)
	if len(stale) == 0 {
		s.recordCoverageReceipt(ctx, tenantID, commandID, d.query, out, true)
		return out
	}
	out.Held = guard.Holds(len(stale), open)
	if stale, ok = WithoutWhatOtherToolsSee(ctx, s.findingRepo, s.logger, tenantID, d.query.ToolName, stale, !out.Held); !ok {
		out.Reason = coverageError
		return out
	}
	if len(stale) == 0 {
		// Another tool still sees each of them.
		out.Held = false
		s.recordCoverageReceipt(ctx, tenantID, commandID, d.query, out, true)
		return out
	}
	out.WouldResolve = stale
	logArgs := []any{
		"command_id", commandID.String(), "tool_name", sanitizeIngestLogField(d.query.ToolName),
		"profile_id", d.query.ProfileID, "covered_assets", len(d.query.AssetIDs),
		"would_resolve", len(stale), "open", open, "held", out.Held,
	}
	// The organization's closing mode decides per finding: close, propose
	// to a person, or keep (off keeps and proposes nothing).
	var proposed []shared.ID
	stale, proposed, _ = s.splitByClosureDecision(ctx, tenantID, stale, vulnerability.ClosureMethodCIDefaultBranch)
	if out.Held {
		// A held run closes nothing; a person decides in Ready to close.
		proposed = append(proposed, stale...)
		stale = nil
	}
	out.Proposed = s.proposeClosures(ctx, tenantID, commandID, cov, d.query, proposed, out.Held, vulnerability.ClosureMethodCIDefaultBranch)
	if out.Held {
		metrics.FindingsCoverageAutoResolve.WithLabelValues("repository", "held").Add(float64(len(out.WouldResolve)))
		s.logger.Warn("repository auto-resolve held for review (blinding guard)", logArgs...)
	} else {
		if len(out.Proposed) > 0 {
			metrics.FindingsCoverageAutoResolve.WithLabelValues("repository", "proposed").Add(float64(len(out.Proposed)))
		}
		cctx, audited := s.withClosingEntry(ctx, tenantID, func(ids []shared.ID) auditapp.AuditEvent {
			return coverageEvent(commandID, d.query, out, open, audit.ActionIngestCoverageAutoResolved, ids, "resolved")
		})
		resolved, err := repo.ResolveRepoCoverageStale(cctx, tenantID, stale)
		if err != nil {
			s.logger.Warn("repository auto-resolve failed", append(logArgs, "error", err)...)
			return out
		}
		out.Resolved = resolved
		MarkToolStopped(ctx, s.findingRepo, s.logger, tenantID, d.query.ToolName, resolved)
		out.resolveAudited = audited && len(resolved) > 0
		metrics.FindingsCoverageAutoResolve.WithLabelValues("repository", "resolved").Add(float64(len(resolved)))
		metrics.FindingsAutoResolved.
			WithLabelValues().Add(float64(len(resolved)))
		s.logger.Info("repository auto-resolve: resolved findings", append(logArgs, "resolved", len(resolved))...)
	}
	s.auditCoverageAutoResolve(ctx, tenantID, commandID, d.query, out, open)
	s.recordCoverageReceipt(ctx, tenantID, commandID, d.query, out, true)
	return out
}

// sensorsDeclareTool applies the v2 tool gate to every sensor that filed a
// report of the run: a sensor that never declared the tool cannot close its
// findings.
func (s *Service) sensorsDeclareTool(ctx context.Context, cov *ingestreport.CommandCoverage, toolName string) bool {
	if s.sensorRepo == nil {
		return false
	}
	checked := map[shared.ID]bool{}
	for _, r := range cov.Reports {
		if _, done := checked[r.SensorID]; done {
			continue
		}
		stored, err := s.sensorRepo.GetByID(ctx, r.SensorID)
		if err != nil || stored == nil || !SensorDeclaresTool(stored.EffectiveTools(), toolName) {
			return false
		}
		checked[r.SensorID] = true
	}
	return true
}

// maxAuditedFindingIDs caps the finding ids listed in one audit entry.
const maxAuditedFindingIDs = 200

func (s *Service) auditCoverageAutoResolve(ctx context.Context, tenantID, commandID shared.ID, q ingestreport.CoverageQuery, out CoverageOutcome, open int) {
	if s.auditSvc == nil && s.auditRepo == nil {
		return
	}
	action := audit.ActionIngestCoverageAutoResolved
	ids := out.Resolved
	decision := "resolved"
	switch {
	case out.Mode != CoverageAutoResolveEnforce || out.Held:
		action = audit.ActionIngestCoverageAutoResolveDryRun
		ids = out.WouldResolve
		decision = "dry_run"
	case len(out.Proposed) > 0:
		// The proposals are recorded like a dry run, in their own entry.
		s.writeCoverageAudit(ctx, tenantID, commandID, q, out, open, audit.ActionIngestCoverageAutoResolveDryRun, out.Proposed, "review")
		if len(ids) == 0 {
			return
		}
	}
	if out.resolveAudited && action == audit.ActionIngestCoverageAutoResolved {
		return // queued with the closing
	}
	s.writeCoverageAudit(ctx, tenantID, commandID, q, out, open, action, ids, decision)
}

func (s *Service) writeCoverageAudit(ctx context.Context, tenantID, commandID shared.ID, q ingestreport.CoverageQuery, out CoverageOutcome, open int,
	action audit.Action, ids []shared.ID, decision string) {
	event := coverageEvent(commandID, q, out, open, action, ids, decision)
	if err := s.writeIngestAuditLog(ctx, auditapp.AuditContext{TenantID: tenantID.String()}, event); err != nil {
		s.logger.Warn("failed to write coverage auto-resolve audit log", "command_id", commandID.String(), "error", err)
	}
}

// coverageEvent is the entry of one evaluation about ids.
func coverageEvent(commandID shared.ID, q ingestreport.CoverageQuery, out CoverageOutcome, open int,
	action audit.Action, ids []shared.ID, decision string) auditapp.AuditEvent {
	event := auditapp.NewSuccessEvent(action, audit.ResourceTypeIngest, commandID.String())
	event.ResourceName = q.ToolName
	event.Message = "coverage-scoped auto-resolve"
	event.Metadata = map[string]any{
		auditMode: string(out.Mode), "decision": decision, "held": out.Held, vaKeyToolName: q.ToolName, "profile_id": q.ProfileID,
		"covered_assets": len(q.AssetIDs), "open": open, "count": len(ids),
		"template_drift": len(out.TemplateDrift), "not_observed": len(out.NotObserved), "proposed": len(out.Proposed),
		auditFindingIDs: auditedIDs(ids), auditFindingIDsTruncated: len(ids) > maxAuditedFindingIDs,
		"kept_open_on_branch": out.KeptOpenOnBranch,
	}
	return event
}
