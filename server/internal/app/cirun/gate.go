package cirun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/notifymsg"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/scmapp"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// EvaluateInput is what the runner tells the gate about its own run.
type EvaluateInput struct {
	// ScanFailures counts scanners that failed to run or to report. Any
	// failure fails the gate (fail closed).
	ScanFailures int
	// RepoPolicy is the repository's .openctem.yml (nil without one).
	RepoPolicy *cirun.RepoPolicy
	// Capabilities is what the job reports about each capability; any
	// capability not uploaded cleanly fails the gate.
	Capabilities []cirun.CapabilityState
	ClientIP     string
	UserAgent    string

	// uploadsNotApplied are the error codes of the run's uploads that failed
	// for good (read from the ingest queue, never from the job).
	uploadsNotApplied []string
}

// Verdict is a gate verdict with its links.
type Verdict struct {
	RunID string `json:"run_id"`
	cirun.GateVerdict
	// RepoFile says what happened to the repository's .openctem.yml:
	// "applied" (it tightened the policy), "ignored" (the organization's
	// policy does not allow repository files), or empty (none sent).
	RepoFile string       `json:"repo_file,omitempty"`
	Links    VerdictLinks `json:"links"`
	// Revision says which verdict revision this is when a decision made in
	// the platform re-judged the run (absent for the first verdict).
	Revision *cirun.RevisionView `json:"revision,omitempty"`
	// DecidedBy is "github_check" when the platform posts this verdict as
	// the OpenCTEM gate check with the organization's GitHub App: a runner
	// in managed mode then exits 0 after a successful upload and the check
	// decides the merge (a later re-judge turns it green without a job
	// re-run). Empty otherwise, and the job's own exit decides (fail
	// closed). Computed when answering, never stored.
	DecidedBy string `json:"decided_by,omitempty"`
	// Markdown is the text of the merge request comment, built for who can
	// read the repository, for a job that posts it itself. Computed when
	// answering, never stored.
	Markdown string `json:"markdown,omitempty"`

	// public marks publicVerdict's copy. withheld is how many findings it
	// gives no details of (manyWithheld: the reader is not told).
	public   bool
	withheld int
	// withheldWhy is the reason the reader is given.
	withheldWhy string
}

// DecidedByGitHubCheck is Verdict.DecidedBy when the App check decides.
const DecidedByGitHubCheck = "github_check"

// SetCheckInstallations lets a verdict say that the GitHub App check
// decides it (Verdict.DecidedBy). Wire it only when the deployment has a
// GitHub App: without it no verdict says so.
func (s *Service) SetCheckInstallations(f InstallationFinder) { s.checkInstalls = f }

// decidedBy is Verdict.DecidedBy for the run: a GitHub run on a verified
// commit (not a fork event on the base commit) of an account with an active
// installation of the App. Any doubt, a lookup error included, is "".
func (s *Service) decidedBy(ctx context.Context, run *cirun.Run) string {
	if s.checkInstalls == nil || run == nil || !run.CommitVerified || (run.Fork && run.PullRequest == "") {
		return ""
	}
	owner, _, ok := GitHubRepository(run.Repository)
	if !ok {
		return ""
	}
	inst, err := s.checkInstalls.ActiveForAccount(ctx, run.TenantID, scmapp.ProviderGitHub, owner)
	if err != nil || inst == nil {
		return ""
	}
	return DecidedByGitHubCheck
}

// VerdictLinks point to the run and its findings in the web console.
type VerdictLinks struct {
	Run      string `json:"run"`
	Findings string `json:"findings"`
}

// ResolvePolicy returns the effective policy of a repository asset and the
// most specific layer it takes a field from (repository, business_unit,
// tenant or default).
func (s *Service) ResolvePolicy(ctx context.Context, tenantID, assetID shared.ID) (cirun.GatePolicy, string, error) {
	res, err := s.ResolveRepositoryPolicy(ctx, tenantID, assetID)
	if err != nil {
		return cirun.GatePolicy{}, "", err
	}
	return res.Policy, res.Source, nil
}

// ResolveRepositoryPolicy returns the effective policy of a repository
// asset with the source of every field, from the policies stored now (never
// from anything the CI job sends).
func (s *Service) ResolveRepositoryPolicy(ctx context.Context, tenantID, assetID shared.ID) (cirun.Resolution, error) {
	ps, err := s.repo.GatePoliciesFor(ctx, tenantID, assetID)
	if err != nil {
		return cirun.Resolution{}, fmt.Errorf("load gate policies: %w", err)
	}
	return cirun.ResolveOn(s.builtinPolicy(ctx, tenantID, ps), ps, s.now().UTC()), nil
}

// BuiltinGatePolicy is the organization's built-in policy
// (cirun.BuiltinGatePolicy): warn, except for the frozen set of organizations
// that had it enforcing before warn became the default. A policy turned on
// for one repository or business unit does not change it.
func (s *Service) BuiltinGatePolicy(ctx context.Context, tenantID shared.ID) cirun.GatePolicy {
	return cirun.BuiltinGatePolicy(s.keepsBuiltinEnforce(ctx, tenantID))
}

// builtinPolicy is BuiltinGatePolicy for a resolution over ps: when the
// organization's own policy sets the mode the built-in mode decides nothing
// and the verdicts are not read.
func (s *Service) builtinPolicy(ctx context.Context, tenantID shared.ID, ps []cirun.GatePolicy) cirun.GatePolicy {
	for _, p := range ps {
		if p.ScopeType == cirun.ScopeTenant && p.Enabled && p.Sets(cirun.FieldMode) {
			return cirun.DefaultGatePolicy()
		}
	}
	return s.BuiltinGatePolicy(ctx, tenantID)
}

// SetBuiltinVerdicts wires the reader that tells whether an organization
// keeps the built-in mode enforcing. Without it the built-in policy is
// enforced for everyone (the behavior before warn became the default).
func (s *Service) SetBuiltinVerdicts(r cirun.BuiltinVerdictReader) { s.builtinVerdicts = r }

// keepsBuiltinEnforce reports whether the tenant is in the frozen set that
// keeps the built-in policy enforcing. Without a reader, or when it fails, the answer is
// yes (enforce, the mode the organization had before): never a silent
// switch to warn.
func (s *Service) keepsBuiltinEnforce(ctx context.Context, tenantID shared.ID) bool {
	if s.builtinVerdicts == nil {
		return true
	}
	keeps, err := s.builtinVerdicts.GateBuiltinEnforce(ctx, tenantID)
	if err != nil {
		s.log.Warn("ci gate built-in mode: built-in mode not read, enforce kept", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return true
	}
	return keeps
}

// Evaluate judges the run against the policy and stores the verdict. A run
// already judged answers its latest revision: a retried gate job cannot
// change it, and gets a pass a decision made since (verdict revisions).
func (s *Service) Evaluate(ctx context.Context, run *cirun.Run, in EvaluateInput) (*Verdict, error) {
	v, err := s.evaluate(ctx, run, in)
	if err == nil && v != nil {
		v.DecidedBy = s.decidedBy(ctx, run)
	}
	return v, err
}

func (s *Service) evaluate(ctx context.Context, run *cirun.Run, in EvaluateInput) (*Verdict, error) {
	if in.ScanFailures < 0 {
		in.ScanFailures = 0
	}
	// A re-run of only the gate job cannot drop the failures of the scans
	// it did not run again: they count until a later attempt reports.
	if run.CarriedScanFailures > in.ScanFailures {
		in.ScanFailures = run.CarriedScanFailures
	}
	// The first verdict is final: asking again returns it unchanged, so a job
	// cannot turn a stored failure into a pass by evaluating again.
	if run.Status == cirun.StatusEvaluated {
		return s.storedVerdict(ctx, run)
	}
	policy, source, err := s.ResolvePolicy(ctx, run.TenantID, run.RepositoryAssetID)
	if err != nil {
		return nil, err
	}
	repoFile := ""
	if in.RepoPolicy != nil {
		if err := in.RepoPolicy.Validate(s.now().UTC()); err != nil {
			return nil, err
		}
		if policy.AllowRepoPolicy {
			policy = policy.Tighten(in.RepoPolicy)
			repoFile = "applied"
			s.requestRepoExceptions(ctx, run, in.RepoPolicy.Exceptions)
		} else {
			repoFile = "ignored"
		}
	}
	// The run's uploads are applied by the ingest worker: wait (bounded) for
	// them, so the verdict is never computed over part of the results. One
	// that failed for good fails the run.
	dead, err := s.waitForUploads(ctx, run)
	if err != nil {
		return nil, err
	}
	in.uploadsNotApplied = dead
	// A report recorded while the verdict is computed would not be in it:
	// SaveVerdict then refuses (ErrRunChanged) and the run is judged again
	// with what it has now.
	for attempt := 1; ; attempt++ {
		v, err := s.judge(ctx, run, in, policy, source, repoFile)
		if errors.Is(err, cirun.ErrRunChanged) && attempt < maxJudgeAttempts {
			fresh, gerr := s.repo.GetRun(ctx, run.TenantID, run.ID)
			if gerr != nil {
				return nil, gerr
			}
			run = fresh
			if run.Status == cirun.StatusEvaluated {
				return s.storedVerdict(ctx, run)
			}
			continue
		}
		return v, err
	}
}

// maxJudgeAttempts bounds how often Evaluate judges a run that keeps
// recording reports; past it the caller gets ErrRunChanged (409) and asks
// again once its uploads are done.
const maxJudgeAttempts = 3

// judge computes the run's verdict and stores it, guarded by the findings
// count the verdict was computed from (run.FindingsCount, read before the
// findings).
func (s *Service) judge(ctx context.Context, run *cirun.Run, in EvaluateInput, policy cirun.GatePolicy, source, repoFile string) (*Verdict, error) {
	findings, err := s.repo.RunFindings(ctx, run.TenantID, run.ID, run.RepositoryAssetID)
	if err != nil {
		return nil, fmt.Errorf("load run findings: %w", err)
	}
	// An approved rule covers findings that existed before it was approved
	// (an exception a repository asked for), not only new ones.
	s.applyActiveRules(ctx, run.TenantID, findings, run.RepositoryAssetID)
	cmp, err := s.newFindings(ctx, run, findings, policy)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	// A break-glass is granted per commit; a commit the job reported (its
	// provider signs none) could name any commit, so it never matches one.
	var override *cirun.GateOverride
	if run.CommitVerified {
		if override, err = s.repo.ActiveOverride(ctx, run.TenantID, run.RepositoryAssetID, run.CommitSHA, now); err != nil {
			return nil, fmt.Errorf("load gate override: %w", err)
		}
	}
	// What a run says it scanned is self-declared, so this does not prove a
	// scan ran; it stops a pipeline edited to drop a capability the
	// repository is expected to have from passing on silence.
	gaps, err := s.repo.ExpectedScanGaps(ctx, run.TenantID, run.ID)
	if err != nil {
		return nil, fmt.Errorf("load expected capabilities: %w", err)
	}
	// A run nothing was uploaded to cannot pass: there is nothing to judge.
	noResults := run.ReportsCount == 0
	// A capability that failed in an earlier attempt of this pipeline run
	// keeps failing it until a report of that capability arrived, whatever
	// the evaluating job says.
	failedCaps := withCarriedCapabilities(cirun.FailedCapabilities(in.Capabilities), run.CarriedFailedCapabilities)
	overCap, err := s.repo.RunFindingsOverCap(ctx, run.TenantID, run.ID)
	if err != nil {
		return nil, fmt.Errorf("load run findings cap: %w", err)
	}
	gin := cirun.GateInput{
		NoResults: noResults,
		Policy:    policy, PolicySource: source, Findings: findings, NewFingerprints: cmp.newSet,
		BaselineBranch: cmp.branch, BaselineKnown: cmp.known, BaselineSetAt: cmp.baselineAt, BaselineEstablished: cmp.established, BaselineDueAt: cmp.dueAt, ScanFailures: in.ScanFailures,
		FailedCapabilities: failedCaps,
		UploadsNotApplied:  len(in.uploadsNotApplied),
		UploadErrors:       in.uploadsNotApplied,
		FindingsOverCap:    overCap,
		ScanGaps:           cirun.WithoutFailed(gaps, failedCaps),
		DefaultBranch:      defaultBranchRun(run),
		Override:           override, Now: now, FindingURL: func(id shared.ID) string { return s.findingURL(run.TenantID, id) },
	}
	if !closesNothing(run) {
		gin.ClosingOff = s.closingOff(ctx, run.RepositoryAssetID)
	}
	if !run.Fork && run.PullRequest == "" {
		if !cmp.known && cmp.branch != "" {
			gin.OtherScanned = s.otherScanned(ctx, run, cmp.branch)
		}
	}
	gv := cirun.Evaluate(gin)
	s.addFixAdvice(ctx, run.TenantID, &gv)
	// What the verdict was computed with, so a decision made later can
	// re-judge the run without the job (verdict revisions).
	snapshot, err := json.Marshal(cirun.NewJudgeSnapshot(gin, repoFile).WithBlocked(gv))
	if err != nil {
		return nil, err
	}
	v := &Verdict{RunID: run.ID.String(), GateVerdict: gv, RepoFile: repoFile, Links: VerdictLinks{
		Run:      s.webURL(run.TenantID, RunPath(run.ID)),
		Findings: s.webURL(run.TenantID, gateFindingsPath(run)),
	}}
	v.linkNotShown()
	detail, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if err := s.repo.SaveVerdictRecord(ctx, cirun.VerdictRecord{TenantID: run.TenantID, RunID: run.ID, Verdict: gv.Verdict,
		Detail: detail, At: now, ExpectFindings: run.FindingsCount, FailedCapabilities: capabilityNames(failedCaps),
		Snapshot: snapshot, GateJobID: run.TokenJobID}); err != nil {
		if errors.Is(err, cirun.ErrRunChanged) {
			return nil, err
		}
		if errors.Is(err, cirun.ErrRunUploadsPending) {
			// An upload was accepted after the wait: judge once it is applied.
			return nil, ErrUploadsPending
		}
		if errors.Is(err, cirun.ErrRunEvaluated) {
			// Another job of the run was judged first.
			return s.storedVerdict(ctx, run)
		}
		return nil, fmt.Errorf("save verdict: %w", err)
	}
	if err := s.repo.RecordRunOutcome(ctx, run.TenantID, run.ID, in.ScanFailures); err != nil {
		return nil, fmt.Errorf("save run outcome: %w", err)
	}
	if requestRun(run) {
		// The code host may not have answered when the report arrived.
		s.noticeNewSecrets(ctx, run, s.raiseSecrets(ctx, run, findings, time.Time{}, nil))
	}
	s.refreshPipeline(ctx, run.TenantID, run.PipelineID)
	s.auditVerdict(ctx, run, in, v)
	// A clean, trusted run closes what it proved fixed (coverage_close.go).
	s.closeCoveredFindings(ctx, run, runCloseInput{scanFailures: in.ScanFailures, failedCaps: len(failedCaps),
		uploadsNotApplied: len(in.uploadsNotApplied), overCap: overCap})
	return v, nil
}

// RunPath is the console page of a CI run: the runs view of the CI/CD page
// with the run open.
func RunPath(id shared.ID) string { return weblink.CIRun(id.String()) }

// storedVerdict returns the verdict a run already has.
func (s *Service) storedVerdict(ctx context.Context, run *cirun.Run) (*Verdict, error) {
	stored, err := s.repo.GetRun(ctx, run.TenantID, run.ID)
	if err != nil {
		return nil, fmt.Errorf("load run: %w", err)
	}
	var v Verdict
	if len(stored.VerdictDetail) == 0 || json.Unmarshal(stored.VerdictDetail, &v) != nil {
		return nil, fmt.Errorf("%w: the run's stored verdict cannot be read", cirun.ErrRunEvaluated)
	}
	return &v, nil
}

// gateFindingsPath is the findings list the verdict links to: the
// repository's findings, and for a run on a branch that does not count as
// exposure (any non-default run is treated so here) its branch-only findings,
// which the default list leaves out (docs/architecture/branch-only-findings.md).
func gateFindingsPath(run *cirun.Run) string {
	p := "/findings?asset_id=" + run.RepositoryAssetID.String()
	if !defaultBranchRun(run) {
		p += "&branch_only=true"
	}
	return p
}

// comparison is what a run's findings are compared with to tell new from
// pre-existing ones.
type comparison struct {
	// newSet holds the new fingerprints; nil means every finding is new.
	newSet map[string]bool
	branch string
	known  bool
	// baselineAt is when the repository's gate baseline was recorded (nil:
	// none).
	baselineAt *time.Time
	// established: this run recorded the repository's first baseline.
	established bool
	// dueAt ends the baseline's grace (nil: no end).
	dueAt *time.Time
}

// newFindings tells which findings the run introduced.
//
// A default-branch run is judged against the repository's gate baseline
// only: the findings open on the default branch when a person recorded it.
// What earlier runs saw never counts, so running a failed default-branch run
// again (or pushing again) cannot turn its findings into pre-existing ones.
// With no baseline every finding is new (fail closed).
//
// A pull request run is compared with its target branch: a finding already
// open there is not the change's doing. When the repository has a gate
// baseline, a finding counts as pre-existing only if it is also in the
// baseline, so a finding that reached the default branch after the baseline
// (for example through a merge that ignored a failed gate) blocks pull
// requests into the default branch too until it is fixed, accepted or
// recorded in a new baseline. A pull request into another protected branch
// (a release branch) is compared with that branch only.
func (s *Service) newFindings(ctx context.Context, run *cirun.Run, findings []cirun.RunFinding, policy cirun.GatePolicy) (comparison, error) {
	baseline, err := s.repo.GateBaseline(ctx, run.TenantID, run.RepositoryAssetID)
	if err != nil {
		return comparison{}, err
	}
	established := false
	if baseline == nil && policy.BaselineOnFirstRun {
		if baseline, err = s.firstRunBaseline(ctx, run); err != nil {
			return comparison{}, err
		}
		established = baseline != nil
	}
	fps := make([]string, 0, len(findings))
	for _, f := range findings {
		fps = append(fps, f.Fingerprint)
	}
	var inBaseline map[string]bool
	cmp := comparison{established: established}
	if baseline != nil {
		at := baseline.SetAt
		cmp.baselineAt = &at
		got, err := s.repo.GateBaselineFingerprints(ctx, run.TenantID, run.RepositoryAssetID, fps)
		if err != nil {
			return comparison{}, fmt.Errorf("read gate baseline: %w", err)
		}
		inBaseline = make(map[string]bool, len(got))
		for _, fp := range got {
			inBaseline[fp] = true
		}
		for _, f := range findings {
			if !baseline.Covers(f) {
				delete(inBaseline, f.Fingerprint)
			}
		}
		// After its grace the baseline's debt blocks again.
		if policy.BaselineGraceDays != nil {
			due := baseline.SetAt.AddDate(0, 0, *policy.BaselineGraceDays)
			cmp.dueAt = &due
			if !s.now().Before(due) {
				inBaseline = map[string]bool{}
			}
		}
	}
	if defaultBranchRun(run) {
		cmp.branch = run.Branch
		if baseline == nil {
			return cmp, nil
		}
		cmp.known = true
		cmp.newSet = map[string]bool{}
		for _, fp := range fps {
			if !inBaseline[fp] {
				cmp.newSet[fp] = true
			}
		}
		return cmp, nil
	}
	br, base := s.baselineBranch(ctx, run)
	cmp.branch = base
	if br == nil {
		// The baseline branch was never scanned: no baseline, everything is
		// new (fail closed).
		return cmp, nil
	}
	open, err := s.baseline.FingerprintsOpenOnBranch(ctx, run.TenantID, br.ID(), fps)
	if err != nil {
		return comparison{}, fmt.Errorf("read baseline: %w", err)
	}
	if len(open) == 0 {
		// Only named, never scanned: the verdict says that there was nothing
		// to compare with.
		if never, err := s.neverScanned(ctx, run.TenantID, br.ID()); err != nil || never {
			return cmp, err
		}
	}
	onBase := make(map[string]bool, len(open))
	// The baseline is of the default branch: it narrows a comparison with
	// the default branch only, not with a release branch.
	narrow := baseline != nil && base == run.DefaultBranch
	for _, fp := range open {
		onBase[fp] = !narrow || inBaseline[fp]
	}
	cmp.known = true
	cmp.newSet = map[string]bool{}
	for _, fp := range fps {
		if !onBase[fp] {
			cmp.newSet[fp] = true
		}
	}
	return cmp, nil
}

// withCarriedCapabilities adds to the capabilities the job reported failed
// those carried from an earlier attempt that no report has cleared since.
func withCarriedCapabilities(failed []cirun.CapabilityState, carried []string) []cirun.CapabilityState {
	seen := make(map[string]bool, len(failed))
	for _, c := range failed {
		seen[c.Name] = true
	}
	for _, name := range carried {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		failed = append(failed, cirun.CapabilityState{Name: name, State: CapabilityCarried,
			Reason: "failed in an earlier attempt of this pipeline run, and no report of it arrived since; run this scan's job again, or start a new pipeline"})
	}
	return failed
}

// CapabilityCarried is the state of a capability carried from an earlier
// attempt of the pipeline run.
const CapabilityCarried = "failed_earlier"

func capabilityNames(cs []cirun.CapabilityState) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Name)
	}
	return out
}

// firstRunBaseline records the repository's gate baseline from its first
// default-branch run: the findings open on the default branch now, this
// run's included, stop blocking, and the verdict says the baseline was
// established. Only once per repository (a baseline it has or had wins),
// only for a run whose branch and commit the provider signed, never for a
// fork. nil when no baseline was recorded.
func (s *Service) firstRunBaseline(ctx context.Context, run *cirun.Run) (*cirun.GateBaseline, error) {
	if !defaultBranchRun(run) || !run.CommitVerified {
		return nil, nil //nolint:nilnil // no baseline recorded
	}
	b := &cirun.GateBaseline{TenantID: run.TenantID, RepositoryAssetID: run.RepositoryAssetID,
		Source: cirun.BaselineSourceFirstRun, SetAt: s.now().UTC()}
	if err := s.repo.SetGateBaseline(ctx, b); err != nil {
		if errors.Is(err, cirun.ErrBaselineExists) {
			return nil, nil //nolint:nilnil // the repository has or had one
		}
		return nil, fmt.Errorf("record first-run gate baseline: %w", err)
	}
	s.logAudit(ctx, run.TenantID, Actor{Email: "ci:" + string(run.Provider)},
		auditapp.NewSuccessEvent(auditdom.ActionCIGateBaselineSet, auditdom.ResourceTypeCIGateBaseline, run.RepositoryAssetID.String()).
			WithResourceName(run.Repository).
			WithSeverity(auditdom.SeverityHigh).
			WithMessage(fmt.Sprintf("CI gate baseline established by the first default-branch run of %s: %d open findings on %s",
				run.Repository, b.FindingsCount, nonEmpty(b.Branch, run.Branch))).
			WithMetadata("source", b.Source).
			WithMetadata("run_id", run.ID.String()).
			WithMetadata("findings", b.FindingsCount))
	aid := run.RepositoryAssetID
	s.alertAdmins(ctx, run.TenantID, breakGlassAlert(AdminAlert{
		Message: notificationdom.Msg("ci.baseline_established", "repository", run.Repository, "count", b.FindingsCount),
		Title:   "CI gate baseline established: " + run.Repository,
		Body: fmt.Sprintf("The first default-branch run of %s recorded its %s as the CI gate baseline: they no longer fail default-branch runs.",
			run.Repository, notifymsg.Counted(b.FindingsCount, "open finding", "open findings")),
		URL: RunPath(run.ID), Aggregate: "ci_gate_baseline", AggregateID: &aid,
		Metadata: map[string]any{"action": "baseline_established", "repository": run.Repository, "findings": b.FindingsCount},
	}))
	return b, nil
}

// baselineBranch picks the branch a run is compared with: the pull or merge
// request's verified base branch when the repository has scanned it and it
// may serve as a baseline (default or protected), else the repository's
// default branch. It is nil when the platform has no such branch. Nothing the
// job reports chooses the baseline (cirun.Hints.BaseRef).
func (s *Service) baselineBranch(ctx context.Context, run *cirun.Run) (*branch.Branch, string) {
	if s.branches == nil || s.baseline == nil {
		return nil, run.DefaultBranch
	}
	if base := s.verifiedBaseRef(ctx, run); base != "" && base != run.DefaultBranch {
		if br, err := s.branches.GetByName(ctx, run.RepositoryAssetID, base); err == nil && br != nil {
			if counts, err := s.baseline.BranchMayBeBaseline(ctx, run.TenantID, br.ID()); err == nil && counts {
				return br, base
			}
		}
	}
	if run.DefaultBranch == "" {
		return nil, ""
	}
	br, err := s.branches.GetByName(ctx, run.RepositoryAssetID, run.DefaultBranch)
	if err != nil {
		return nil, run.DefaultBranch
	}
	return br, run.DefaultBranch
}

// verifiedBaseRef is a pull or merge request run's base branch from a
// verified source, "" when there is none:
//   - GitHub: base_ref, signed in the pull request's token (the only claim
//     that fills Run.BaseRef: the job's hint is ignored);
//   - GitLab: the merge request's target branch, read from GitLab through the
//     organization's connection (the token signs none);
//   - other providers: none, so the default branch is the baseline.
func (s *Service) verifiedBaseRef(ctx context.Context, run *cirun.Run) string {
	if (run.PullRequest == "" && !gitlabMergeRequestEvent(run)) || run.Fork {
		return ""
	}
	switch run.Provider {
	case cirun.ProviderGitHub:
		return run.BaseRef
	case cirun.ProviderGitLab:
		return s.gitlabTargetBranch(ctx, run)
	}
	return ""
}

// gitlabTargetBranch reads a GitLab merge request run's target branch from
// GitLab. Any failure gives "" (compared with the default branch).
func (s *Service) gitlabTargetBranch(ctx context.Context, run *cirun.Run) string {
	if s.gitlab == nil {
		return ""
	}
	host, project, found := gitlabRunProject(run)
	if !found || host == "" || project == "" {
		return ""
	}
	api, _, err := s.gitlab.GitLabClientFor(ctx, run.TenantID, host, project)
	if err != nil {
		return ""
	}
	// A merge request pipeline whose token named only its source branch.
	mrRun, err := gitlabMergeRequestRun(ctx, api, project, run)
	if err != nil {
		s.log.Debug("ci gate: merge request pipeline not read", "run_id", run.ID.String())
		return ""
	}
	iid, err := strconv.Atoi(mrRun.PullRequest)
	if err != nil || iid <= 0 {
		return ""
	}
	mr, err := api.MergeRequest(ctx, project, iid)
	if err != nil || mr == nil || (mr.IID != 0 && mr.IID != iid) {
		s.log.Debug("ci gate: merge request target not read", "run_id", run.ID.String())
		return ""
	}
	return cirun.CleanBranchName(mr.TargetBranch)
}

// webURL is the console link to path for the organization (pkg/weblink).
func (s *Service) webURL(tenantID shared.ID, path string) string {
	return strings.TrimRight(s.cfg.WebBaseURL, "/") + weblink.WithOrg(path, tenantID.String())
}

func (s *Service) findingURL(tenantID, id shared.ID) string {
	return s.webURL(tenantID, "/findings/"+id.String())
}

func (s *Service) auditVerdict(ctx context.Context, run *cirun.Run, in EvaluateInput, v *Verdict) {
	actor := Actor{Email: ciActor(cirun.Claims{Provider: run.Provider, Actor: run.Actor}), IP: in.ClientIP, UserAgent: in.UserAgent}
	ev := auditapp.NewSuccessEvent(auditdom.ActionCIRunEvaluated, auditdom.ResourceTypeCIRun, run.ID.String()).
		WithResourceName(run.Repository).
		WithMessage(fmt.Sprintf("CI gate %s for %s at %s (%d blocking)", v.Verdict, run.Repository, shortSHA(run.CommitSHA), v.Summary.Blocking)).
		WithMetadata("verdict", v.Verdict).
		WithMetadata("would_fail", v.WouldFail).
		WithMetadata("policy_source", v.Policy.Source).
		WithMetadata("blocking", v.Summary.Blocking).
		WithMetadata("new", v.Summary.New).
		WithMetadata("accepted", v.Summary.Accepted).
		WithMetadata("scan_failures", in.ScanFailures).
		WithMetadata("commit_sha", run.CommitSHA).
		WithMetadata("pipeline_run_id", run.ExternalRunID)
	if v.Verdict == cirun.VerdictFail {
		ev = ev.WithSeverity(auditdom.SeverityMedium)
	}
	s.logAudit(ctx, run.TenantID, actor, ev)
	if v.Override != nil {
		s.logAudit(ctx, run.TenantID, actor,
			auditapp.NewSuccessEvent(auditdom.ActionCIGateOverrideUsed, auditdom.ResourceTypeCIGateOverride, v.Override.ID).
				WithResourceName(run.Repository).
				WithMessage(fmt.Sprintf("Break-glass let %s at %s pass the CI gate with %d blocking finding(s)",
					run.Repository, shortSHA(run.CommitSHA), v.Summary.Blocking)).
				WithMetadata("run_id", run.ID.String()).
				WithMetadata("commit_sha", run.CommitSHA).
				WithMetadata("blocking", v.Summary.Blocking))
		var oid *shared.ID
		if id, err := shared.IDFromString(v.Override.ID); err == nil {
			oid = &id
		}
		s.alertAdmins(ctx, run.TenantID, breakGlassAlert(AdminAlert{
			Message: notificationdom.Msg("ci.break_glass_used", "repository", run.Repository,
				"commit", shortSHA(run.CommitSHA), "blocking", v.Summary.Blocking),
			Title: "CI break-glass used: " + run.Repository,
			Body: fmt.Sprintf("Break-glass let %s at %s pass the CI gate with %s.",
				run.Repository, shortSHA(run.CommitSHA), notifymsg.Counted(v.Summary.Blocking, "blocking finding", "blocking findings")),
			URL: RunPath(run.ID), Aggregate: "ci_gate_override", AggregateID: oid,
			Metadata: map[string]any{"action": "used", "repository": run.Repository, "commit_sha": run.CommitSHA,
				"run_id": run.ID.String(), "blocking": v.Summary.Blocking},
		}))
	}
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// BaselineDiffOutput splits fingerprints into new and pre-existing.
type BaselineDiffOutput struct {
	New             []string `json:"new"`
	PreExisting     []string `json:"pre_existing"`
	BaseBranch      string   `json:"base_branch"`
	BaseBranchKnown bool     `json:"base_branch_known"`
}

// maxBaselineFingerprints bounds one baseline request.
const maxBaselineFingerprints = 10_000

// BaselineDiff tells the runner which of its fingerprints are already open
// on the default branch (for inline comments on new findings only). The
// repository and branch are the run's, never the request's.
func (s *Service) BaselineDiff(ctx context.Context, run *cirun.Run, fingerprints []string) (*BaselineDiffOutput, error) {
	if len(fingerprints) > maxBaselineFingerprints {
		return nil, fmt.Errorf("%w: at most %d fingerprints", shared.ErrValidation, maxBaselineFingerprints)
	}
	out := &BaselineDiffOutput{New: append([]string{}, fingerprints...), PreExisting: []string{}, BaseBranch: run.DefaultBranch}
	if len(fingerprints) == 0 {
		return out, nil
	}
	br, base := s.baselineBranch(ctx, run)
	out.BaseBranch = base
	if br == nil {
		return out, nil // an unscanned baseline means everything is new
	}
	open, err := s.baseline.FingerprintsOpenOnBranch(ctx, run.TenantID, br.ID(), fingerprints)
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	pre := make(map[string]bool, len(open))
	for _, fp := range open {
		pre[fp] = true
	}
	out.New = out.New[:0]
	for _, fp := range fingerprints {
		if pre[fp] {
			out.PreExisting = append(out.PreExisting, fp)
		} else {
			out.New = append(out.New, fp)
		}
	}
	out.BaseBranchKnown = true
	return out, nil
}

// requestRepoExceptions turns a repository file's exceptions into pending
// suppression requests on the run's repository, from a non-fork
// default-branch run of a verified commit only (the file there was reviewed
// and merged). Duplicates of an open request are skipped. Audited; best
// effort: a failure is logged and never changes the verdict.
func (s *Service) requestRepoExceptions(ctx context.Context, run *cirun.Run, exceptions []cirun.RepoException) {
	if len(exceptions) == 0 || !defaultBranchRun(run) || !run.CommitVerified {
		return
	}
	actor := Actor{Email: ciActor(cirun.Claims{Provider: run.Provider, Actor: run.Actor})}
	created, err := s.repo.RequestRepoExceptions(ctx, run.TenantID, run.RepositoryAssetID, run.Repository, actor.Email, exceptions)
	if err != nil {
		s.log.Warn("repository exceptions not requested", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		return
	}
	if created == 0 {
		return
	}
	from := ".openctem.yml"
	switch exceptions[0].Source {
	case cirun.ExceptionSourceInline:
		from = "inline ignore comments"
	case cirun.ExceptionSourceIgnoreFile:
		from = "a scanner ignore file"
	}
	s.logAudit(ctx, run.TenantID, actor, auditapp.NewSuccessEvent(auditdom.ActionCIRepoExceptionsRequested, auditdom.ResourceTypeCIRun, run.ID.String()).
		WithResourceName(run.Repository).
		WithMessage(fmt.Sprintf("%s requested %d suppression(s) from %s at %s (pending approval)", run.Repository, created, from, shortSHA(run.CommitSHA))).
		WithMetadata("requested", created).
		WithMetadata("source", nonEmptyPrefix("", exceptions[0].Source)).
		WithMetadata("commit_sha", run.CommitSHA))
}

// linkNotShown gives the reason that counts the findings no line shows the
// link to the list that has them. The link is in its text too: the CI runners
// in use print a reason's text only.
func (v *Verdict) linkNotShown() {
	for i := range v.Reasons {
		if r := &v.Reasons[i]; r.Code == cirun.ReasonNotShown && v.Links.Findings != "" {
			r.URL = v.Links.Findings
			r.Message += ": " + v.Links.Findings
		}
	}
}

// fixAdviceReader reads what the findings of a verdict's lines say about
// fixing them (the Postgres run repository).
type FixAdviceReader interface {
	FindingFixAdvice(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]cirun.FixAdvice, error)
}

// addFixAdvice puts the fix on the verdict's lines, with one read for the
// findings the lines show. A verdict is never held back for its wording: a
// failed read leaves the lines without a fix.
func (s *Service) addFixAdvice(ctx context.Context, tenantID shared.ID, v *cirun.GateVerdict) {
	r, ok := s.repo.(FixAdviceReader)
	ids := v.AdviceIDs()
	if !ok || len(ids) == 0 {
		return
	}
	advice, err := r.FindingFixAdvice(ctx, tenantID, ids)
	if err != nil {
		s.log.Warn("ci gate: the fix of the findings could not be read", "error", err)
		return
	}
	v.AddFixAdvice(advice)
}
