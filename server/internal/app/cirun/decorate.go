package cirun

// Posting a run's verdict to GitHub: the "OpenCTEM gate" check run on the
// commit and one summary comment on the pull request
// (docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md, section 3).
//
// The check is what branch protection can require: it is posted by the
// platform with the organization's GitHub App installation, never by the job,
// so a pull request cannot skip or forge it by editing its workflow. Branch
// protection must pin the check's source to the OpenCTEM app, or any token
// that may write checks (a workflow's own) could post one with the same
// name.
//
// The check of a commit is judged over every pipeline's latest verdict on
// that commit (CommitVerdicts), not only the run being posted: the code host
// keeps the latest check of a name, so judging one run at a time would let a
// second workflow, added by the pull request, replace a failing check with
// a passing one.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/outbox"
	scmappsvc "github.com/openctemio/openctem/server/internal/app/scmapp"
	"github.com/openctemio/openctem/server/internal/infra/scm/githubapp"
	"github.com/openctemio/openctem/server/internal/infra/scm/gitlabapi"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/scmapp"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// CheckName is the check run branch protection requires.
const CheckName = "OpenCTEM gate"

// Check run conclusions.
const (
	conclusionSuccess = "success"
	conclusionFailure = "failure"
	conclusionNeutral = "neutral"
	// conclusionActionRequired: only a scanner failure fails the gate; the
	// run must be fixed and run again, nothing in the code was judged.
	conclusionActionRequired = "action_required"
)

// GitHubPoster posts to GitHub with an installation (githubapp.App).
type GitHubPoster interface {
	CreateCheckRun(ctx context.Context, installationID int64, owner, repo string, c githubapp.CheckRun) error
	GetPullRequest(ctx context.Context, installationID int64, owner, repo string, number int) (*githubapp.PullRequest, error)
	UpsertIssueComment(ctx context.Context, installationID int64, owner, repo string, number int, marker, body string) error
	PullRequestsForCommit(ctx context.Context, installationID int64, owner, repo, sha string) ([]githubapp.PullRequest, error)
	CommitParents(ctx context.Context, installationID int64, owner, repo, sha string) ([]string, error)
}

// InstallationFinder finds the tenant's installation on an account.
type InstallationFinder interface {
	ActiveForAccount(ctx context.Context, tenantID shared.ID, provider, accountLogin string) (*scmapp.Installation, error)
}

// DecorationRepository queues runs to post.
type DecorationRepository interface {
	ClaimDecorations(ctx context.Context, limit int) ([]cirun.Run, error)
	FinishDecoration(ctx context.Context, tenantID, runID shared.ID, revision int, state, detail string) error
	// CommitVerdicts returns the latest evaluated verdict of each pipeline
	// on any of the commits of the repository.
	CommitVerdicts(ctx context.Context, tenantID, assetID shared.ID, shas []string) ([]cirun.CommitVerdict, error)
	// PullRequestPassed reports whether the last evaluated run of a pull
	// request on the repository passed the gate.
	PullRequestPassed(ctx context.Context, tenantID, assetID shared.ID, pullRequest string) (bool, error)
	// RepostAsPublic marks the repository's runs public and queues the run
	// that wrote the comment of each pull request and pipeline to be posted
	// again (cirun.Run.Repost), except on the given run's pull request and
	// pipeline and where a newer run writes it. It returns how many.
	RepostAsPublic(ctx context.Context, tenantID, assetID, except shared.ID) (int, error)
	// NewerCommentState reports whether a newer run of the run's pull request
	// and pipeline wrote their comment (cirun.DecorationPosted), is writing it
	// (cirun.DecorationPosting) or neither ("").
	NewerCommentState(ctx context.Context, run *cirun.Run) (string, error)
}

// GitLabClients opens the tenant's GitLab connection for a project
// (scmapp.Service).
type GitLabClients interface {
	GitLabClientFor(ctx context.Context, tenantID shared.ID, host, projectPath string) (scmappsvc.GitLabAPI, int64, error)
}

// DecorationJob posts queued verdicts.
type DecorationJob struct {
	notifier Notifier
	gitlab   GitLabClients
	repo     DecorationRepository
	installs InstallationFinder
	github   GitHubPoster
	webBase  string
	log      *logger.Logger
}

// NewDecorationJob creates the job. webBase is the console URL for links.
func NewDecorationJob(repo DecorationRepository, installs InstallationFinder, github GitHubPoster, webBase string, log *logger.Logger) *DecorationJob {
	if log == nil {
		log = logger.NewNop()
	}
	return &DecorationJob{repo: repo, installs: installs, github: github, webBase: strings.TrimRight(webBase, "/"),
		log: log.With("job", "ci-decoration")}
}

// SetNotifier enables the ungated-merge alert.
func (j *DecorationJob) SetNotifier(n Notifier) { j.notifier = n }

// SetGitLab enables posting GitLab commit statuses and merge request notes.
func (j *DecorationJob) SetGitLab(g GitLabClients) { j.gitlab = g }

// decorationBatch bounds one pass.
const decorationBatch = 20

// Run posts up to one batch and returns how many runs it handled.
func (j *DecorationJob) Run(ctx context.Context) (int, error) {
	runs, err := j.repo.ClaimDecorations(ctx, decorationBatch)
	if err != nil {
		return 0, fmt.Errorf("claim CI decorations: %w", err)
	}
	for i := range runs {
		run := &runs[i]
		state, detail := j.decorate(ctx, run)
		if err := j.repo.FinishDecoration(ctx, run.TenantID, run.ID, run.VerdictRevision, state, detail); err != nil {
			j.log.Warn("ci decoration state not saved", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		}
	}
	return len(runs), nil
}

// GitHubRepository splits a repository asset name "github.com/owner/name".
func GitHubRepository(name string) (owner, repo string, ok bool) {
	rest, found := strings.CutPrefix(strings.ToLower(name), "github.com/")
	if !found {
		return "", "", false
	}
	owner, repo, found = strings.Cut(rest, "/")
	if !found || owner == "" || repo == "" || strings.Contains(repo, "/") {
		return "", "", false
	}
	return owner, repo, true
}

func (j *DecorationJob) decorate(ctx context.Context, run *cirun.Run) (string, string) {
	owner, repo, ok := GitHubRepository(run.Repository)
	if !ok {
		if run.Provider == cirun.ProviderGitLab {
			return j.decorateGitLab(ctx, run)
		}
		return cirun.DecorationSkipped, "not a github.com repository"
	}
	if j.github == nil {
		return cirun.DecorationSkipped, "this deployment has no GitHub App"
	}
	inst, err := j.installs.ActiveForAccount(ctx, run.TenantID, scmapp.ProviderGitHub, owner)
	if errors.Is(err, scmapp.ErrNotFound) {
		return cirun.DecorationSkipped, "no GitHub App installation for " + owner
	}
	if err != nil {
		return cirun.DecorationRetry, "installation lookup failed"
	}
	var v Verdict
	if len(run.VerdictDetail) == 0 || json.Unmarshal(run.VerdictDetail, &v) != nil {
		return cirun.DecorationFailed, "the stored verdict cannot be read"
	}

	sha, prNumber, prState := "", 0, ""
	visibility, current := "", true
	if run.PullRequest != "" {
		n, err := strconv.Atoi(run.PullRequest)
		if err != nil || n <= 0 {
			return cirun.DecorationSkipped, "no pull request number"
		}
		pr, err := j.github.GetPullRequest(ctx, inst.InstallationID, owner, repo, n)
		if err != nil {
			return outcome(err, "read the pull request")
		}
		// The run judged the pull request's merge commit (or its head); a
		// pull request that moved on since gets its check from its next run.
		// This is also what stops a run from putting its verdict on another
		// pull request's commit: the head comes from GitHub, not the job.
		current, err = j.githubRunIsCurrent(ctx, inst.InstallationID, owner, repo, run, pr)
		if err != nil {
			return outcome(err, "read the run's commit")
		}
		if !current && !run.Repost {
			return cirun.DecorationSkipped, "the pull request has newer commits"
		}
		sha, prNumber, prState = pr.Head.SHA, n, githubPullRequestFinished(pr)
		visibility = pr.Base.Repo.Visibility
	} else {
		if !run.CommitVerified || run.CommitSHA == "" {
			return cirun.DecorationSkipped, "no verified commit"
		}
		// A fork event (pull_request_target, workflow_run, issue_comment) carries the base
		// branch's commit but judged code the fork chose: its verdict never
		// goes on the base commit, where it would satisfy a required check.
		if run.Fork {
			return cirun.DecorationSkipped, "a fork event's verdict is not posted on the base commit"
		}
		sha = run.CommitSHA
	}

	others, err := j.otherFailures(ctx, run, sha)
	if err != nil {
		return cirun.DecorationRetry, "could not read the other verdicts on the commit"
	}
	runURL := weblink.Console(j.webBase, RunPath(run.ID), run.TenantID.String())
	shown := &v
	if publicRepository(visibility, run.Visibility) {
		shown = publicVerdict(run, &v, visibility)
		j.repostAsPublic(ctx, run, visibility)
	}
	if run.Repost && (prNumber == 0 || prState != "") {
		return cirun.DecorationPosted, "comment not rewritten: the pull request is " + nonEmpty(prState, "unknown")
	}
	if !run.Repost {
		if err := j.github.CreateCheckRun(ctx, inst.InstallationID, owner, repo, buildCheckRun(run, shown, sha, runURL, others)); err != nil {
			return outcome(err, "post the check run")
		}
	}
	if prNumber == 0 && run.IsDefaultBranch && !run.Fork {
		j.checkUngatedMerge(ctx, run, inst.InstallationID, owner, repo, sha)
	}
	if prNumber > 0 && prState != "" {
		// Owner decision: a closed, merged or locked pull request gets no
		// comment; the check run above still records the verdict.
		j.log.Info("pull request comment not posted: the pull request is "+prState,
			"run_id", run.ID.String(), "pull_request", prNumber)
		return cirun.DecorationPosted, "check run only: the pull request is " + prState + ", no comment posted"
	}
	if prNumber > 0 {
		if st, detail := j.newerComment(ctx, run); st != "" {
			return st, detail
		}
		marker := commentMarker(run)
		if err := j.github.UpsertIssueComment(ctx, inst.InstallationID, owner, repo, prNumber, marker,
			buildComment(run, shown, runURL, marker, others)); err != nil {
			return outcome(err, "post the pull request comment")
		}
	}
	return cirun.DecorationPosted, ""
}

// repostAsPublic queues the comments the platform wrote on the repository's
// other open pull requests while it was not known to be public, so they are
// rewritten without the details. Only when the code host or the token says
// public, never when nobody could tell. Best effort: a failure is logged and
// the next post tries again.
func (j *DecorationJob) repostAsPublic(ctx context.Context, run *cirun.Run, now string) {
	if run.Repost || (now != cirun.VisibilityPublic && run.Visibility != cirun.VisibilityPublic) {
		return
	}
	n, err := j.repo.RepostAsPublic(ctx, run.TenantID, run.RepositoryAssetID, run.ID)
	if err != nil {
		j.log.Warn("comments of a public repository not queued for rewriting", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		return
	}
	if n > 0 {
		j.log.Info("comments queued for rewriting: the repository is public", "repository_asset_id", run.RepositoryAssetID.String(), "count", n)
	}
}

// newerComment ends the rewriting of a comment that a newer run of the pull
// request wrote after the rewriting was queued, and puts it off while one is
// writing it: an older verdict never replaces a newer one. The state is ""
// when the comment may be written.
func (j *DecorationJob) newerComment(ctx context.Context, run *cirun.Run) (state, detail string) {
	if !run.Repost {
		return "", ""
	}
	newer, err := j.repo.NewerCommentState(ctx, run)
	switch {
	case err != nil:
		return cirun.DecorationRetry, "could not read the newer runs"
	case newer == cirun.DecorationPosted:
		return cirun.DecorationPosted, "comment not rewritten: a newer run wrote it"
	case newer != "":
		return cirun.DecorationRetry, "a newer run is writing the comment"
	}
	return "", ""
}

// githubPullRequestFinished names why a pull request gets no comment
// ("merged", "closed", "locked"), or "" when it is open.
func githubPullRequestFinished(pr *githubapp.PullRequest) string {
	switch {
	case pr.Merged || pr.MergedAt != nil:
		return "merged"
	case strings.EqualFold(pr.State, "closed"):
		return "closed"
	case pr.Locked:
		return "locked"
	}
	return ""
}

// githubRunIsCurrent reports whether a pull request run judged the pull
// request's head as GitHub reports it: the head itself, the merge commit,
// or (GitHub recomputes the merge commit when the base branch moves) an
// earlier merge of the same head, its parents read from GitHub.
func (j *DecorationJob) githubRunIsCurrent(ctx context.Context, installationID int64, owner, repo string, run *cirun.Run, pr *githubapp.PullRequest) (bool, error) {
	if strings.EqualFold(pr.MergeCommitSHA, run.CommitSHA) || strings.EqualFold(pr.Head.SHA, run.CommitSHA) {
		return true, nil
	}
	return j.mergeOfHead(ctx, installationID, owner, repo, run.CommitSHA, pr.Head.SHA)
}

// pullRequestNumber is the pull request's number, 0 when it is none.
func pullRequestNumber(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// HeadIsCurrent (HeadChecker) reports whether a pull or merge request run
// still judges the request as it stands on the code host: the request is
// open and the run's verified commit is its head, by the same comparison
// the decoration makes before it posts. Anything it cannot tell (no
// connection, no installation, a fork, an unverified commit, a closed or
// merged request) is false: nothing is re-judged then. A code-host error is
// returned so the re-judge is retried.
func (j *DecorationJob) HeadIsCurrent(ctx context.Context, run *cirun.Run) (bool, error) {
	if run == nil || (run.PullRequest == "" && !gitlabMergeRequestEvent(run)) || run.Fork || !run.CommitVerified || run.CommitSHA == "" {
		return false, nil
	}
	if owner, repo, ok := GitHubRepository(run.Repository); ok {
		n := pullRequestNumber(run.PullRequest)
		if n <= 0 {
			return false, nil
		}
		if j.github == nil || j.installs == nil {
			return false, nil
		}
		inst, err := j.installs.ActiveForAccount(ctx, run.TenantID, scmapp.ProviderGitHub, owner)
		if errors.Is(err, scmapp.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		pr, err := j.github.GetPullRequest(ctx, inst.InstallationID, owner, repo, n)
		if err != nil {
			return false, err
		}
		if pr == nil || !strings.EqualFold(pr.State, "open") || pr.Merged {
			return false, nil
		}
		return j.githubRunIsCurrent(ctx, inst.InstallationID, owner, repo, run, pr)
	}
	if run.Provider != cirun.ProviderGitLab || j.gitlab == nil {
		return false, nil
	}
	host, project, found := gitlabRunProject(run)
	if !found || host == "" || project == "" {
		return false, nil
	}
	api, _, err := j.gitlab.GitLabClientFor(ctx, run.TenantID, host, project)
	if errors.Is(err, scmapp.ErrNotFound) || errors.Is(err, scmapp.ErrAmbiguousGitLab) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if run, err = gitlabMergeRequestRun(ctx, api, project, run); err != nil {
		return false, err
	}
	n := pullRequestNumber(run.PullRequest)
	if n <= 0 {
		return false, nil
	}
	mr, err := api.MergeRequest(ctx, project, n)
	if err != nil {
		return false, err
	}
	if mr == nil || mr.State != "opened" {
		return false, nil
	}
	current, _ := gitlabRunIsCurrent(run, mr)
	return current, nil
}

// mergeOfHead reports whether commit is a merge commit with head among its
// parents, as GitHub reports them.
func (j *DecorationJob) mergeOfHead(ctx context.Context, installationID int64, owner, repo, commit, head string) (bool, error) {
	if commit == "" || head == "" {
		return false, nil
	}
	parents, err := j.github.CommitParents(ctx, installationID, owner, repo, commit)
	var se *githubapp.StatusError
	if errors.As(err, &se) && (se.Status == 404 || se.Status == 422) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(parents) < 2 {
		return false, nil
	}
	for _, p := range parents {
		if strings.EqualFold(p, head) {
			return true, nil
		}
	}
	return false, nil
}

// checkUngatedMerge alerts when the default-branch commit came from a merged
// pull request whose last gate verdict was not a pass (or that was never
// judged): the merge did not wait for the gate. Best effort: a lookup error
// is logged and the decoration goes on.
func (j *DecorationJob) checkUngatedMerge(ctx context.Context, run *cirun.Run, installationID int64, owner, repo, sha string) {
	if j.notifier == nil {
		return
	}
	prs, err := j.github.PullRequestsForCommit(ctx, installationID, owner, repo, sha)
	if err != nil {
		j.log.Warn("ungated-merge check skipped", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		return
	}
	for _, pr := range prs {
		if pr.MergedAt == nil || *pr.MergedAt == "" || !strings.EqualFold(pr.Base.Ref, run.Branch) {
			continue
		}
		passed, err := j.repo.PullRequestPassed(ctx, run.TenantID, run.RepositoryAssetID, strconv.Itoa(pr.Number))
		if err != nil {
			j.log.Warn("ungated-merge check failed", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
			return
		}
		if passed {
			continue
		}
		j.alertUngatedMerge(ctx, run, "Pull request", "#", pr.Number, sha,
			"Require the OpenCTEM gate check in branch protection.")
	}
}

// alertUngatedMerge tells the organization's channels that a pull or merge
// request was merged and its last verdict was not a pass.
func (j *DecorationJob) alertUngatedMerge(ctx context.Context, run *cirun.Run, kind, sign string, number int, sha, fix string) {
	aggID, _ := uuid.Parse(run.ID.String())
	if err := j.notifier.Enqueue(ctx, outbox.EnqueueParams{TenantID: run.TenantID,
		EventType: string(integration.EventTypeCIUngatedMerge), AggregateType: "ci_run", AggregateID: &aggID,
		Title: fmt.Sprintf("Merged without a passing CI gate: %s %s%d", run.Repository, sign, number),
		Body: fmt.Sprintf("%s %s%d of %s was merged into %s at %s, and its last OpenCTEM gate verdict was not a pass. %s",
			kind, sign, number, run.Repository, plain(run.Branch, 100), shortSHA(sha), fix),
		Severity: notificationdom.SeverityHigh, URL: RunPath(run.ID),
		Metadata: map[string]any{metaRepository: run.Repository, "pull_request": number, metaCommitSHA: sha,
			"repository_asset_id": run.RepositoryAssetID.String()}}); err != nil {
		j.log.Warn("ungated-merge alert not enqueued", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
	}
}

// maxCommitRequests bounds the merge requests of one commit that are looked
// at.
const maxCommitRequests = 5

// checkUngatedGitLabMerge is checkUngatedMerge for a GitLab project.
func (j *DecorationJob) checkUngatedGitLabMerge(ctx context.Context, run *cirun.Run, api scmappsvc.GitLabAPI, project string) {
	if j.notifier == nil {
		return
	}
	mrs, err := api.MergeRequestsForCommit(ctx, project, run.CommitSHA)
	if err != nil {
		j.log.Warn("ungated-merge check skipped", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
		return
	}
	for i := range mrs[:min(len(mrs), maxCommitRequests)] {
		mr := &mrs[i]
		if mr.State != "merged" || mr.TargetBranch != run.Branch {
			continue
		}
		passed, err := j.gitlabRequestPassed(ctx, run, api, project, mr)
		if err != nil {
			j.log.Warn("ungated-merge check failed", "run_id", run.ID.String(), "error", logger.SanitizeError(err))
			return
		}
		if !passed {
			j.alertUngatedMerge(ctx, run, "Merge request", "!", mr.IID, run.CommitSHA,
				"Turn on Pipelines must succeed in the project's merge request settings.")
		}
	}
}

// gitlabRequestPassed reports whether the last verdict of a merge request was
// a pass. Most merge request pipelines name only their commit, not the
// request, so the verdicts on its head (or merged result) count too: every
// pipeline's latest has to be a pass.
func (j *DecorationJob) gitlabRequestPassed(ctx context.Context, run *cirun.Run, api scmappsvc.GitLabAPI, project string, mr *gitlabapi.MergeRequest) (bool, error) {
	passed, err := j.repo.PullRequestPassed(ctx, run.TenantID, run.RepositoryAssetID, strconv.Itoa(mr.IID))
	if err != nil || passed {
		return passed, err
	}
	shas := []string{mr.SHA}
	// The list does not carry the request's pipeline.
	full, err := api.MergeRequest(ctx, project, mr.IID)
	if err != nil {
		return false, err
	}
	if full != nil && full.HeadPipeline != nil && full.HeadPipeline.SHA != "" && full.HeadPipeline.SHA != mr.SHA {
		shas = append(shas, full.HeadPipeline.SHA)
	}
	verdicts, err := j.repo.CommitVerdicts(ctx, run.TenantID, run.RepositoryAssetID, shas)
	if err != nil {
		return false, err
	}
	judged := false
	for _, v := range verdicts {
		// A fast-forward merge puts the request's own commit on the branch:
		// this run is not the request's.
		if v.RunID == run.ID {
			continue
		}
		if v.Verdict != cirun.VerdictPass {
			return false, nil
		}
		judged = true
	}
	return judged, nil
}

// decorateGitLab sets the "OpenCTEM gate" commit status and one merge
// request note with the tenant's GitLab connection for the project. For a
// merge request the status goes on the merge request's head as GitLab
// reports it, and only when that is the run's verified commit.
func (j *DecorationJob) decorateGitLab(ctx context.Context, run *cirun.Run) (string, string) {
	host, project, found := gitlabRunProject(run)
	if !found || host == "" || project == "" || j.gitlab == nil {
		return cirun.DecorationSkipped, "no GitLab connection"
	}
	api, authorID, err := j.gitlab.GitLabClientFor(ctx, run.TenantID, host, project)
	if errors.Is(err, scmapp.ErrNotFound) {
		return cirun.DecorationSkipped, "no GitLab connection for this group"
	}
	if errors.Is(err, scmapp.ErrAmbiguousGitLab) {
		j.log.Warn("ci decoration skipped: two GitLab connections on this host could serve the project",
			"run_id", run.ID.String(), "host", host)
		return cirun.DecorationSkipped, "two GitLab connections on this host under different paths hold this project " +
			"and the run does not say which instance it came from: remove the connection that does not serve it"
	}
	if err != nil {
		return cirun.DecorationRetry, "GitLab connection unavailable"
	}
	var v Verdict
	if len(run.VerdictDetail) == 0 || json.Unmarshal(run.VerdictDetail, &v) != nil {
		return cirun.DecorationFailed, "the stored verdict cannot be read"
	}
	if !run.CommitVerified || run.CommitSHA == "" {
		return cirun.DecorationSkipped, "no verified commit"
	}
	// A merge request pipeline whose token named only its source branch:
	// GitLab names the merge request.
	if run, err = gitlabMergeRequestRun(ctx, api, project, run); err != nil {
		return gitlabOutcome(err, "read the pipeline")
	}
	mrIID := 0
	mrState := ""
	var pipelineID int64
	if run.PullRequest != "" {
		n, err := strconv.Atoi(run.PullRequest)
		if err != nil || n <= 0 {
			return cirun.DecorationSkipped, "no merge request number"
		}
		mr, err := api.MergeRequest(ctx, project, n)
		if err != nil {
			return gitlabOutcome(err, "read the merge request")
		}
		current, pid := gitlabRunIsCurrent(run, mr)
		if !current && !run.Repost {
			return cirun.DecorationSkipped, "the merge request has newer commits"
		}
		mrIID, pipelineID, mrState = n, pid, mr.State
	}
	others, err := j.otherFailures(ctx, run, run.CommitSHA)
	if err != nil {
		return cirun.DecorationRetry, "could not read the other verdicts on the commit"
	}
	state := "success"
	if c := commitConclusion(&v, others); c == conclusionFailure || c == conclusionActionRequired {
		state = "failed"
	}
	runURL := weblink.Console(j.webBase, RunPath(run.ID), run.TenantID.String())
	visibility := ""
	if p, err := api.GetProject(ctx, project); err == nil && p != nil {
		visibility = p.Visibility
	}
	shown := &v
	if publicRepository(visibility, run.Visibility) {
		shown = publicVerdict(run, &v, visibility)
		j.repostAsPublic(ctx, run, visibility)
	}
	if !run.Repost {
		if err := api.SetCommitStatus(ctx, project, run.CommitSHA, state, CheckName, runURL, plain(commitTitle(&v, others), 250), pipelineID); err != nil {
			return gitlabOutcome(err, "set the commit status")
		}
	}
	if mrIID > 0 && gitlabMergeRequestFinished(mrState) {
		// Owner decision: a closed or merged merge request gets no note (its
		// readers moved on); the commit status above still records the verdict.
		j.log.Info("merge request note not posted: the merge request is "+mrState,
			"run_id", run.ID.String(), "merge_request", mrIID)
		return cirun.DecorationPosted, "commit status only: the merge request is " + mrState + ", no note posted"
	}
	if mrIID > 0 {
		if st, detail := j.newerComment(ctx, run); st != "" {
			return st, detail
		}
		marker := commentMarker(run)
		if err := api.UpsertMergeRequestNote(ctx, project, mrIID, authorID, marker, buildComment(run, shown, runURL, marker, others)); err != nil {
			return gitlabOutcome(err, "post the merge request note")
		}
	}
	if mrIID == 0 && run.PullRequest == "" && run.IsDefaultBranch && !run.Fork {
		j.checkUngatedGitLabMerge(ctx, run, api, project)
	}
	return cirun.DecorationPosted, ""
}

// gitlabMergeRequestFinished reports whether GitLab's merge request state
// is one that never gets a note: closed, merged, or locked (being merged).
func gitlabMergeRequestFinished(state string) bool {
	switch state {
	case "closed", "merged", "locked":
		return true
	}
	return false
}

// gitlabRunProject splits a GitLab run's repository into the host to find
// its connection by and the project path (gitlabHostProject).
func gitlabRunProject(run *cirun.Run) (host, project string, ok bool) {
	return gitlabHostProject(run.Repository, run.Issuer)
}

// gitlabRunIsCurrent reports whether a merge request run judged the merge
// request as it stands, and the pipeline its status attaches to. A
// detached merge request pipeline runs on the merge request's head (mr.SHA).
// A merged results pipeline (refs/merge-requests/<n>/merge) runs on a
// commit GitLab made by merging the head into the target, which is never
// mr.SHA: it is current when it is the merge request's head pipeline (same
// pipeline id as the run's, same commit as the run's verified one). Its
// status goes on that commit, attached to that pipeline, which is what the
// merge request shows. A merge train run (/train) is neither and is skipped.
func gitlabRunIsCurrent(run *cirun.Run, mr *gitlabapi.MergeRequest) (bool, int64) {
	if mr == nil {
		return false, 0
	}
	if strings.EqualFold(mr.SHA, run.CommitSHA) {
		return true, 0
	}
	hp := mr.HeadPipeline
	if !strings.HasSuffix(run.Ref, "/merge") || hp == nil || hp.ID <= 0 ||
		strconv.FormatInt(hp.ID, 10) != run.ExternalRunID || !strings.EqualFold(hp.SHA, run.CommitSHA) {
		return false, 0
	}
	return true, hp.ID
}

// gitlabOutcome maps a GitLab error: a refusal GitLab will repeat is final
// and says what to change (the decoration detail the console shows); a rate
// limit, a server error and anything else is retried with backoff.
func gitlabOutcome(err error, what string) (string, string) {
	var se *gitlabapi.StatusError
	if !errors.As(err, &se) {
		return cirun.DecorationRetry, "could not " + what
	}
	if fix := gitlabRefusalFix(se.Status); fix != "" {
		return cirun.DecorationFailed, fmt.Sprintf("could not %s: GitLab answered %d: %s", what, se.Status, fix)
	}
	if se.Status == http.StatusTooManyRequests {
		return cirun.DecorationRetry, fmt.Sprintf("could not %s: GitLab rate limit, retried", what)
	}
	return cirun.DecorationRetry, fmt.Sprintf("could not %s: GitLab answered %d, retried", what, se.Status)
}

// gitlabRefusalFix says what to change for a final GitLab refusal ("" when
// the status is not one).
func gitlabRefusalFix(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "the group access token expired or was revoked; connect the group again with a new token (api scope, Developer role)"
	case http.StatusForbidden:
		return "the group access token needs the api scope and at least the Developer role in the group"
	case http.StatusNotFound:
		return "the project or merge request is not visible to the group access token; the project must be in the connected group (or a subgroup)"
	case http.StatusUnprocessableEntity, http.StatusBadRequest:
		return "GitLab refused the request (the commit or merge request may no longer exist)"
	}
	return ""
}

// outcome maps a GitHub error: a refusal GitHub will repeat (the app has no
// access to the repository, the commit is unknown) is final; a rate limit
// and anything else is retried.
func outcome(err error, what string) (string, string) {
	var se *githubapp.StatusError
	if errors.As(err, &se) && se.RateLimited {
		return cirun.DecorationRetry, fmt.Sprintf("could not %s: GitHub rate limit", what)
	}
	if errors.As(err, &se) {
		switch se.Status {
		case http.StatusUnauthorized, http.StatusForbidden:
			return cirun.DecorationFailed, fmt.Sprintf("could not %s: GitHub answered %d: the GitHub App needs access to the repository "+
				"with Checks and Pull requests write permissions (accept new permissions in its installation settings)", what, se.Status)
		case http.StatusNotFound:
			return cirun.DecorationFailed, fmt.Sprintf("could not %s: GitHub answered 404: the repository is not in the OpenCTEM GitHub App installation", what)
		case http.StatusUnprocessableEntity:
			return cirun.DecorationFailed, fmt.Sprintf("could not %s: GitHub answered 422: the commit or pull request no longer exists", what)
		}
		return cirun.DecorationRetry, fmt.Sprintf("could not %s: GitHub answered %d, retried", what, se.Status)
	}
	return cirun.DecorationRetry, "could not " + what
}

// commitFailures says how the other pipelines on the commit went: how many
// failed the gate and how many passed only in warn mode. The run being
// posted is not counted.
type commitFailures struct {
	Failed, WouldFail int
	// FailedURL opens one of the failing runs in the console.
	FailedURL string
}

// otherFailures reads the latest verdict of every pipeline on the run's
// commit (and on the check's commit when that differs: a pull request run
// judges the merge commit, the check goes on the head).
func (j *DecorationJob) otherFailures(ctx context.Context, run *cirun.Run, checkSHA string) (commitFailures, error) {
	var f commitFailures
	shas := []string{run.CommitSHA}
	if checkSHA != "" && !strings.EqualFold(checkSHA, run.CommitSHA) {
		shas = append(shas, checkSHA)
	}
	vs, err := j.repo.CommitVerdicts(ctx, run.TenantID, run.RepositoryAssetID, shas)
	if err != nil {
		return f, err
	}
	for _, v := range vs {
		if v.RunID == run.ID {
			continue
		}
		switch {
		case v.Verdict == cirun.VerdictFail:
			if f.Failed == 0 {
				f.FailedURL = weblink.Console(j.webBase, RunPath(v.RunID), run.TenantID.String())
			}
			f.Failed++
		case v.WouldFail:
			f.WouldFail++
		}
	}
	return f, nil
}

// commitConclusion is the strictest of the run's conclusion and the other
// pipelines' verdicts on the commit.
func commitConclusion(v *Verdict, others commitFailures) string {
	c := conclusion(v)
	switch {
	case c == conclusionFailure || others.Failed > 0:
		return conclusionFailure
	case c == conclusionActionRequired:
		return conclusionActionRequired
	case c == conclusionNeutral || others.WouldFail > 0:
		return conclusionNeutral
	}
	return conclusionSuccess
}

// commitTitle is checkTitle, or why another pipeline decides the check.
func commitTitle(v *Verdict, others commitFailures) string {
	if conclusion(v) != conclusionFailure && others.Failed > 0 {
		return fmt.Sprintf("Failed: %d other pipeline(s) on this commit failed the gate", others.Failed)
	}
	return checkTitle(v)
}

// othersMarkdown explains a check decided by another pipeline.
func (f commitFailures) markdown() string {
	if f.Failed == 0 {
		return ""
	}
	return fmt.Sprintf("%d other pipeline(s) on this commit failed the gate, so the check fails: "+
		"the gate takes the strictest verdict of every pipeline on a commit. [Open a failing run](%s)\n\n",
		f.Failed, f.FailedURL)
}

func commentMarker(run *cirun.Run) string {
	key := "default"
	if run.PipelineID != nil {
		key = run.PipelineID.String()
	}
	return "<!-- openctem-gate:" + key + " -->"
}

func conclusion(v *Verdict) string {
	switch {
	case v.Verdict == cirun.VerdictFail && onlyScanFailures(v):
		return conclusionActionRequired
	case v.Verdict == cirun.VerdictFail:
		return conclusionFailure
	case v.WouldFail:
		return conclusionNeutral
	default:
		return conclusionSuccess
	}
}

// onlyScanFailures reports whether the blocking reasons are scanner
// failures only: no finding blocked.
func onlyScanFailures(v *Verdict) bool {
	scan := false
	for _, r := range v.Reasons {
		switch {
		case r.Code == cirun.ReasonScanFailure:
			scan = true
		case r.Mode == "" && isBlockingCode(r.Code):
			return false
		}
	}
	return scan
}

func checkTitle(v *Verdict) string {
	switch conclusion(v) {
	case conclusionActionRequired:
		return "Action required: a scanner failed, the run could not be judged"
	case conclusionFailure:
		return fmt.Sprintf("Failed: %d blocking finding(s)", v.Summary.Blocking)
	case conclusionNeutral:
		return fmt.Sprintf("Passed in warn mode: %d finding(s) would block", v.Summary.Blocking)
	}
	return "Passed"
}

func buildCheckRun(run *cirun.Run, v *Verdict, sha, runURL string, others commitFailures) githubapp.CheckRun {
	c := githubapp.CheckRun{Name: CheckName, HeadSHA: sha, Conclusion: commitConclusion(v, others), DetailsURL: runURL,
		ExternalID: run.ID.String(), Title: commitTitle(v, others),
		Summary: others.markdown() + summaryMarkdown(v, runURL)}
	level := conclusionFailure
	if c.Conclusion != conclusionFailure {
		level = "warning"
	}
	for _, r := range v.Reasons {
		if r.File == "" || r.Line <= 0 || !isBlockingCode(r.Code) {
			continue
		}
		l := level
		if r.Mode == cirun.FindingModeComment {
			// Listed by the policy without failing the gate.
			l = "notice"
		}
		c.Annotations = append(c.Annotations, githubapp.CheckAnnotation{Path: r.File, StartLine: r.Line, EndLine: r.Line,
			AnnotationLevel: l, Title: plain(r.Title, 200), Message: plain(r.Message, 500)})
	}
	return c
}

func isBlockingCode(code string) bool {
	switch code {
	case cirun.ReasonSecret, cirun.ReasonKEV, cirun.ReasonEPSS, cirun.ReasonSeverity:
		return true
	}
	return false
}

func summaryMarkdown(v *Verdict, runURL string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d finding(s) judged: %d new, %d already on %s, %d accepted, %d blocking.\n\n",
		v.Summary.Evaluated, v.Summary.New, v.Summary.PreExisting, md(nonEmpty(v.Baseline.Branch, "the default branch"), 100),
		v.Summary.Accepted, v.Summary.Blocking)
	fmt.Fprintf(&b, "Policy: %s (%s).\n\n", md(v.Policy.Mode, 20), md(v.Policy.Source, 20))
	writeReasons(&b, v, 20)
	if n := v.withheldText(); n != "" {
		fmt.Fprintf(&b, "- %s are not listed here, because %s. [See them in %s](%s)\n", n, v.withheldWhy, brand.Name(), runURL)
	}
	fmt.Fprintf(&b, "\n[Open the run in %s](%s)\n", brand.Name(), runURL)
	return b.String()
}

// writeReasons lists the verdict's reasons: at most limit lines about
// findings, every reason about the run itself, and how many findings that
// leaves out.
func writeReasons(b *strings.Builder, v *Verdict, limit int) {
	n, notShown := 0, v.Summary.NotShown
	// What is left of the blocking count once every line is written: a
	// verdict stored before not_shown existed says nothing else.
	blocking := v.Summary.Blocking
	cut := 0 // blocking findings of the lines past the limit
	for _, r := range v.Reasons {
		if r.Code == cirun.ReasonNotShown || r.Message == withheldPrefix+v.withheldWhy {
			continue
		}
		about := findingReason(r)
		if about {
			if n == limit {
				notShown += r.Findings()
				if r.Blocks() {
					cut += r.Findings()
				}
				continue
			}
			n++
		}
		if r.Blocks() {
			blocking -= r.Findings()
		}
		line := "- **" + md(reasonLabel(r.Code), 40) + "**"
		if r.Mode == cirun.FindingModeComment {
			line += " (not blocking)"
		}
		if r.Severity != "" {
			line += " (" + md(r.Severity, 20) + ")"
		}
		if r.Title != "" {
			line += ": " + md(r.Title, 200)
			if r.Package != "" {
				line += ": " + md(r.Message, 300)
			}
		} else {
			line += ": " + md(r.Message, 300)
		}
		if r.File != "" {
			loc := r.File
			if r.Line > 0 {
				loc += ":" + strconv.Itoa(r.Line)
			}
			line += " in `" + code(loc, 200) + "`"
		}
		b.WriteString(line + "\n")
	}
	if v.public {
		// The rest of the blocking count includes older problems.
		blocking = v.Summary.NotShownBlocking + cut
	}
	blocking = max(blocking, 0)
	if notShown = max(notShown, blocking); notShown > 0 {
		fmt.Fprintf(b, "- %s. [See them all](%s)\n", cirun.NotShownText(notShown, blocking), v.Links.Findings)
	}
}

func reasonLabel(code string) string {
	switch code {
	case cirun.ReasonSecret:
		return "Secret"
	case "secret_pre_existing":
		return "Secret already on the default branch (rotate it)"
	case cirun.ReasonKEV:
		return "Known exploited"
	case cirun.ReasonEPSS:
		return "EPSS"
	case cirun.ReasonSeverity:
		return "Severity"
	case cirun.ReasonScanFailure:
		return "Scan failure"
	case cirun.ReasonMissingCapability:
		return "Expected scan missing"
	case cirun.ReasonCapabilityNotStated, cirun.ReasonCapabilityNotSeenYet:
		return "Expected scan not seen"
	case cirun.ReasonUploadNotApplied, cirun.ReasonCapabilityFailed:
		return "Scan did not reach the platform"
	case cirun.ReasonOverride:
		return "Break-glass"
	case cirun.ReasonNoBaseline:
		return "No baseline"
	case cirun.ReasonClosingOff:
		return "Nothing closes"
	}
	return code
}

func buildComment(run *cirun.Run, v *Verdict, runURL, marker string, others commitFailures) string {
	var b strings.Builder
	b.WriteString(marker + "\n")
	icon := map[string]string{conclusionFailure: "Failed", conclusionNeutral: "Passed (warn mode)", conclusionSuccess: "Passed",
		conclusionActionRequired: "Action required (a scanner failed)"}[commitConclusion(v, others)]
	fmt.Fprintf(&b, "### %s: %s\n\n", CheckName, icon)
	fmt.Fprintf(&b, "Commit `%s` compared with `%s`.\n\n", code(shortSHA(run.CommitSHA), 12),
		code(nonEmpty(v.Baseline.Branch, "the default branch"), 100))
	b.WriteString(others.markdown())
	b.WriteString(summaryMarkdown(v, runURL))
	return b.String()
}

// md makes scanner or user text safe inside Markdown: one line, control and
// format characters removed, Markdown and HTML punctuation escaped, capped.
// An at sign is also followed by a word joiner (U+2060), so no code host
// reads a mention ("@all", "@owner") from scanner text, whatever its
// version does with an escaped one: a finding title must never notify
// anybody. A quick action ("/merge") only acts at the start of a line, and
// no line of the comment starts with scanner text. '%' (a GitLab
// milestone reference), '$' (a snippet reference, and inline math) and ':'
// (an emoji, or a "scheme:" a renderer turns into a link) are escaped too,
// so scanner text never links to another object or renders as math.
func md(s string, n int) string {
	s = plain(s, n)
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune("\\`*_{}[]()#+-.!|<>~@&%$:", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
		if r == '@' {
			b.WriteRune(wordJoiner)
		}
	}
	return b.String()
}

// wordJoiner is U+2060: invisible, and not part of a name, so it ends any
// mention an at sign would start.
const wordJoiner = '\u2060'

// code makes text safe inside an inline code span (no backticks).
func code(s string, n int) string {
	return strings.ReplaceAll(plain(s, n), "`", "'")
}

// plain is s on one line without control or format characters, capped at n
// runes.
func plain(s string, n int) string {
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count == n {
			b.WriteString("…")
			break
		}
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			continue
		default:
			b.WriteRune(r)
		}
		count++
	}
	return b.String()
}
